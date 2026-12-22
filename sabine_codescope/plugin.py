"""
Sabine CodeScope Plugin — Codebase Intelligence Engine.
Implements the SabineToolPlugin protocol.
Signed: SmokerGreenOG
"""
from pathlib import Path
from importlib.metadata import PackageNotFoundError, version as _pkg_version

try:
    from sabine_tool_api import (
        ToolMetadata, ToolRequest, ToolResult, ToolStatus, SabineToolPlugin,
    )
except ModuleNotFoundError as exc:
    if exc.name != "sabine_tool_api":
        raise
    from ._vendor.sabine_tool_api import (
        ToolMetadata, ToolRequest, ToolResult, ToolStatus, SabineToolPlugin,
    )


# ── Version: single source of truth (package metadata) ──

try:
    _PLUGIN_VERSION = _pkg_version("sabine-codescope")
except PackageNotFoundError:
    _PLUGIN_VERSION = "2.4.0rc1"  # P0.14: matches pyproject + wrapper fallback

METADATA = ToolMetadata(
    tool_id="codescope",
    display_name="CodeScope Codebase Intelligence",
    plugin_version=_PLUGIN_VERSION,
    operations=("analyze", "quick_health", "scan_security", "find_dead_code", "version", "review_edit"),
    supported_platforms=("windows", "linux", "macos"),
    requires_network=False,
    executes_external_code=True,   # P0.8: Git CLI subprocess
    dependencies=(),
)


def probe() -> ToolStatus:
    """CodeScope is pure Python — always available."""
    return ToolStatus(
        dependency_id="codescope",
        available=True,
        path=None,
        version=None,
        supported=True,
    )


def execute(request: ToolRequest) -> ToolResult:
    """Dispatch an operation to the appropriate handler."""
    if request.operation == "analyze":
        return _analyze(request)
    elif request.operation == "quick_health":
        return _quick_health(request)
    elif request.operation == "scan_security":
        return _scan_security(request)
    elif request.operation == "find_dead_code":
        return _find_dead_code(request)
    elif request.operation == "review_edit":
        return _review_edit(request)
    elif request.operation == "version":
        return _get_version()
    return ToolResult(
        success=False, tool_id="codescope", operation=request.operation,
        error_code="UNKNOWN_OPERATION",
        error_message=f"Unknown operation: {request.operation}",
    )


def _review_edit(request):
    from . import AgentTask, EditRejected

    args = request.arguments
    try:
        if not isinstance(args, dict) or set(args) - {"project_path", "file", "candidate"}:
            raise ValueError("invalid proposal")
        root = request.project_path or args.get("project_path")
        if not root or not isinstance(args["candidate"], str):
            raise ValueError("invalid proposal")
        if len(args["candidate"]) > 1_000_000:
            raise ValueError("oversized proposal")
        task = AgentTask.from_host(root)
        decision = task.review(args["file"], args["candidate"].encode("utf-8"))
    except EditRejected as exc:
        return ToolResult(success=False, tool_id="codescope", operation="review_edit",
                          data=exc.decision, error_code="EDIT_REJECTED", error_message=str(exc))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        return ToolResult(success=False, tool_id="codescope", operation="review_edit",
                          error_code="REVIEW_UNAVAILABLE", error_message="Cannot verify proposal")
    return ToolResult(success=True, tool_id="codescope", operation="review_edit", data=decision)


def _validate_project_path(project_path) -> tuple[bool, str, str]:
    """Validate a requested project directory.

    Returns (ok, error_code, error_message).
    """
    if not project_path or not isinstance(project_path, str):
        return False, "INVALID_INPUT", "No project_path provided"
    try:
        path = Path(project_path)
        if not path.exists():
            return False, "PATH_NOT_FOUND", f"Path not found: {project_path}"
        if not path.is_dir():
            return False, "NOT_A_DIRECTORY", (
                f"Project path must be a directory, not a file: {project_path}"
            )
    except (OSError, ValueError) as exc:
        return False, "INVALID_PATH", f"Invalid project path: {exc}"
    return True, "", ""


def _analyze(request: ToolRequest) -> ToolResult:
    """Run full multi-dimensional project analysis."""
    from sabine_codescope.wrapper import analyze, ScanPolicy
    from pathlib import Path

    args = request.arguments or {}
    project_path = args.get("project_path", "")
    include_git = args.get("include_git", True)
    include_security = args.get("include_security", True)

    ok, code, message = _validate_project_path(project_path)
    if not ok:
        return ToolResult(success=False, tool_id="codescope", operation="analyze",
                         error_code=code, error_message=message)

    # P2.1: Build ScanPolicy from request arguments
    policy_args = args.get("policy", {}) or {}
    # P0.10: Validate policy is a mapping BEFORE ScanPolicy(**policy_args).
    # A list, string, or integer would cause TypeError instead of INVALID_POLICY.
    if not isinstance(policy_args, dict):
        return ToolResult(
            success=False, tool_id="codescope", operation="analyze",
            error_code="INVALID_POLICY",
            error_message=(
                f"policy must be a mapping (dict), got {type(policy_args).__name__}"
            ),
        )
    try:
        policy = ScanPolicy(**policy_args) if policy_args else ScanPolicy()
    except TypeError as exc:
        return ToolResult(
            success=False, tool_id="codescope", operation="analyze",
            error_code="INVALID_POLICY",
            error_message=f"Invalid policy: {exc}",
        )

    include_reports = args.get("include_reports", False)

    # P0.9: Pass caller request_id for cancellation support (optional attr)
    request_id = getattr(request, "request_id", None) or None  # "" from real API -> None
    result = analyze(project_path, include_git=include_git,
                    include_security=include_security,
                    policy=policy, include_reports=include_reports,
                    request_id=request_id)

    # P0 R7: Extract scan_meta BEFORE any success/failure branching
    scan_meta = result.get("scan_metadata", {})

    if not result.get("success"):
        # P0.10: Preserve ALL completed module data in partial results.
        # When e.g. only deps fails, the caller still needs security,
        # dead_code, and complexity results that were already computed.
        status = result.get("status", "failed")
        if status == "timed_out":
            error_code = "ANALYSIS_TIMED_OUT"
            error_msg = "CodeScope scan exceeded its deadline"
        elif status == "cancelled":
            error_code = "ANALYSIS_CANCELLED"
            error_msg = result.get("cancel_reason", "Scan cancelled")
        elif status == "partial":
            error_code = "ANALYSIS_PARTIAL"
            error_msg = "CodeScope scan is incomplete"
        else:
            error_code = result.get("error_code", "EXECUTION_ERROR")
            error_msg = result.get("error", "Analysis failed")
        return ToolResult(
            success=False, tool_id="codescope", operation="analyze",
            error_code=error_code, error_message=error_msg,
            data={
                "project": result.get("project", ""),
                "status": status,
                "security": result.get("security", {}),
                "dead_code": result.get("dead_code", {}),
                "complexity": result.get("complexity", {}),
                "dependencies_graph": result.get("dependencies_graph", {}),
                "git": result.get("git", {}),
                "health_score": result.get("health_score", {}),
                "scan_metadata": scan_meta,
                "errors": scan_meta.get("errors", []),
                "warnings": scan_meta.get("warnings", []),
                # P0.14: Include minimal failure report when requested
                "report_json": result.get("report_json") if include_reports else None,
            },
        )

    # P2.1: Check scan metadata for completeness
    analysis_complete = scan_meta.get("analysis_complete", True)

    return ToolResult(
        success=analysis_complete,  # partial/timed-out = not success
        tool_id="codescope", operation="analyze",
        data={
            "project": result.get("project", ""),
            "health_score": result.get("health_score", {}),
            "languages": result.get("languages", {}),
            "files": result.get("files", {}),
            "security": result.get("security", {}),
            "complexity": result.get("complexity", {}),
            "dead_code": result.get("dead_code", {}),
            "dependencies_graph": result.get("dependencies_graph", {}),
            "git": result.get("git", {}),
            "delta": result.get("delta", {}),
            "scan_metadata": scan_meta,
            "analysis_complete": analysis_complete,
            # Include reports only when requested
            "report_json": result.get("report_json") if include_reports else None,
            "report_markdown": result.get("report_markdown") if include_reports else None,
            "report_terminal": result.get("report_terminal") if include_reports else None,
            "report_sarif": result.get("report_sarif") if include_reports else None,
        },
    )


def _quick_health(request: ToolRequest) -> ToolResult:
    """Fast health check for a project."""
    from sabine_codescope.wrapper import quick_health

    project_path = (request.arguments or {}).get("project_path", "")
    ok, code, message = _validate_project_path(project_path)
    if not ok:
        return ToolResult(success=False, tool_id="codescope", operation="quick_health",
                         error_code=code, error_message=message)

    result = quick_health(project_path)
    if "error" in result or "error_code" in result:
        # P0.14: Preserve the wrapper's specific error code
        code = result.get("error_code", "EXECUTION_ERROR")
        msg = result.get("error", "Quick health check failed")
        return ToolResult(success=False, tool_id="codescope",
                         operation="quick_health",
                         error_code=code, error_message=msg)
    return ToolResult(success=True, tool_id="codescope", operation="quick_health",
                     data={"health": result})


def _scan_security(request: ToolRequest) -> ToolResult:
    """Quick security-only scan."""
    from sabine_codescope.wrapper import scan_security

    project_path = (request.arguments or {}).get("project_path", "")
    ok, code, message = _validate_project_path(project_path)
    if not ok:
        return ToolResult(success=False, tool_id="codescope", operation="scan_security",
                         error_code=code, error_message=message)

    result = scan_security(project_path)
    # P0 R5: Check wrapper error results
    if "error" in result or "error_code" in result:
        return ToolResult(success=False, tool_id="codescope", operation="scan_security",
                         error_code=result.get("error_code", "EXECUTION_ERROR"),
                         error_message=result.get("error", "Analysis failed"))
    return ToolResult(success=True, tool_id="codescope", operation="scan_security",
                     data=result)


def _find_dead_code(request: ToolRequest) -> ToolResult:
    """Quick dead-code-only scan."""
    from sabine_codescope.wrapper import find_dead_code

    project_path = (request.arguments or {}).get("project_path", "")
    ok, code, message = _validate_project_path(project_path)
    if not ok:
        return ToolResult(success=False, tool_id="codescope", operation="find_dead_code",
                         error_code=code, error_message=message)

    result = find_dead_code(project_path)
    # P0 R5: Check wrapper error results
    if "error" in result or "error_code" in result:
        return ToolResult(success=False, tool_id="codescope", operation="find_dead_code",
                         error_code=result.get("error_code", "EXECUTION_ERROR"),
                         error_message=result.get("error", "Analysis failed"))
    return ToolResult(success=True, tool_id="codescope", operation="find_dead_code",
                     data=result)


def _get_version() -> ToolResult:
    from sabine_codescope.wrapper import version as codescope_version
    return ToolResult(
        success=True, tool_id="codescope", operation="version",
        data={"version": codescope_version()},
    )


def cancel(request_id: str) -> bool:
    """Cancel an active scan by request_id."""
    from sabine_codescope.context import cancel_request
    return cancel_request(request_id)


def cleanup() -> None:
    """Cancel all active CodeScope scans and wait for completion.

    P0.14: After signalling cancellation, polls until all registered
    scans have finished or a timeout expires. This ensures no scan
    continues after plugin unload/shutdown.
    """
    import time
    from sabine_codescope.context import _active_requests, _request_lock

    # Snapshot and cancel all
    with _request_lock:
        request_ids = list(_active_requests.keys())
    for rid in request_ids:
        cancel(rid)

    # Wait for scans to finish (cooperative cancellation)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        with _request_lock:
            if not _active_requests:
                break
        time.sleep(0.05)


# ─── Plugin class (entry-point factory) ───

class CodeScopePlugin:
    """SabineToolPlugin implementation for CodeScope intelligence engine."""

    metadata: ToolMetadata = METADATA

    def probe(self) -> ToolStatus:
        return probe()

    def execute(self, request: ToolRequest) -> ToolResult:
        return execute(request)

    def cancel(self, request_id: str) -> bool:
        return cancel(request_id)

    def cleanup(self) -> None:
        cleanup()


def create_plugin() -> CodeScopePlugin:
    """Entry-point factory. Returns a configured CodeScopePlugin instance."""
    return CodeScopePlugin()
