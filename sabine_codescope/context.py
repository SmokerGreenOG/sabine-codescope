"""
Scan context — execution control, cancellation, and module isolation.

Phase 2 of deterministic scan: every analyzer checks a shared ScanContext
so timeouts and cancellations interrupt work inside long-running loops.

Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable


# ── Exceptions ──────────────────────────────────────────────────────


class ScanCancelledError(Exception):
    """Raised when a scan is explicitly cancelled."""
    def __init__(self, request_id: str):
        self.request_id = request_id
        super().__init__(f"Scan cancelled: {request_id}")


class ScanTimeoutError(Exception):
    """Raised when a scan exceeds its deadline."""
    def __init__(self, request_id: str, deadline: float):
        self.request_id = request_id
        self.deadline = deadline
        super().__init__(f"Scan timed out: {request_id} (deadline: {deadline:.1f}s)")


# ── ScanContext ─────────────────────────────────────────────────────


@dataclass(slots=True)
class ScanContext:
    """Shared execution context passed to every analyzer.

    Analyzers call `checkpoint()` during file iteration, parsing loops,
    graph construction, and report generation to allow cooperative
    cancellation and timeout.

    Attributes:
        request_id: Unique identifier for this scan request.
        deadline: Absolute monotonic time after which the scan times out.
        cancel_event: threading.Event set when cancellation is requested.
    """
    request_id: str
    deadline: float | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)

    def checkpoint(self) -> None:
        """Check cancellation and timeout. Raises if either condition is met.

        Call this inside file iteration loops, parsing, graph construction,
        and report generation. Keep it cheap — it's called frequently.
        """
        if self.cancel_event.is_set():
            raise ScanCancelledError(self.request_id)
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise ScanTimeoutError(self.request_id, self.deadline)

    def cancel(self) -> None:
        """Signal cancellation. Thread-safe."""
        self.cancel_event.set()

    @property
    def is_cancelled(self) -> bool:
        return self.cancel_event.is_set()

    @property
    def is_expired(self) -> bool:
        if self.deadline is None:
            return False
        return time.monotonic() >= self.deadline


# ── Module execution result ─────────────────────────────────────────


@dataclass(slots=True)
class ModuleExecution:
    """Result of running a single analyzer module with isolation.

    When status is 'failure', the scan continues with partial results.
    Only ScanCancelledError and ScanTimeoutError propagate (not caught).
    """
    name: str
    status: str           # 'success', 'failure', 'skipped'
    result: dict | None = None
    error_type: str | None = None
    error_message: str | None = None
    duration_ms: float = 0
    files_processed: int = 0
    bytes_processed: int = 0

    @classmethod
    def success(cls, name: str, result: dict, *,
                duration_ms: float = 0,
                files_processed: int = 0,
                bytes_processed: int = 0) -> 'ModuleExecution':
        return cls(
            name=name, status='success', result=result,
            duration_ms=duration_ms,
            files_processed=files_processed,
            bytes_processed=bytes_processed,
        )

    @classmethod
    def failure(cls, name: str, *,
                error_type: str = '',
                error_message: str = '',
                duration_ms: float = 0) -> 'ModuleExecution':
        return cls(
            name=name, status='failure',
            error_type=error_type,
            error_message=error_message,
            duration_ms=duration_ms,
        )

    @classmethod
    def skipped(cls, name: str, reason: str = '') -> 'ModuleExecution':
        return cls(
            name=name, status='skipped',
            error_message=reason,
        )


# ── Module runner ───────────────────────────────────────────────────


def run_module(
    name: str,
    callback: Callable[..., dict],
    *args: Any,
    context: ScanContext | None = None,
    **kwargs: Any,
) -> ModuleExecution:
    """Run an analyzer module with isolation and checkpointing.

    Args:
        name: Module name for reporting.
        callback: The analyzer function to call.
        *args, **kwargs: Arguments passed to the callback.
        context: Optional ScanContext for cancellation/timeout.

    Returns:
        ModuleExecution with status, result, timing, and any error info.

    Raises:
        ScanCancelledError: If context is cancelled (not caught — propagates).
        ScanTimeoutError: If context deadline exceeded (not caught — propagates).
    """
    t0 = time.monotonic()

    try:
        # Checkpoint before starting
        if context:
            context.checkpoint()
            # Forward context to the callback so it can checkpoint internally
            kwargs['context'] = context

        result = callback(*args, **kwargs)
        duration = round((time.monotonic() - t0) * 1000, 1)

        # Extract file counts from result — P1: use explicit fields when present.
        # Modules now report `files_processed` (files actually analyzed) and
        # `bytes_processed` (actual bytes read from disk, not LOC).
        files_processed = 0
        bytes_processed = 0
        if isinstance(result, dict):
            files_processed = result.get('files_processed', result.get('files_analyzed', 0))
            bytes_processed = result.get('bytes_processed', 0)

        return ModuleExecution.success(
            name=name, result=result,
            duration_ms=duration,
            files_processed=files_processed,
            bytes_processed=bytes_processed,
        )

    except ScanCancelledError:
        raise  # propagate — caller must handle

    except ScanTimeoutError:
        raise  # propagate — caller must handle

    except Exception as exc:
        duration = round((time.monotonic() - t0) * 1000, 1)
        return ModuleExecution.failure(
            name=name,
            error_type=type(exc).__name__,
            error_message=str(exc),
            duration_ms=duration,
        )


# ── Active request registry ─────────────────────────────────────────
# Maps request_id → ScanContext for external cancellation.

_active_requests: dict[str, ScanContext] = {}
_request_lock = threading.Lock()  # P0.9: thread-safe registry access


def register_request(request_id: str, context: ScanContext) -> bool:
    """Register an active scan so it can be cancelled by request_id.

    P0.11: Returns False (and does NOT overwrite) if the request_id
    is already active. The caller should use a unique ID or handle
    the collision. Returns True on successful registration.
    """
    with _request_lock:
        if request_id in _active_requests:
            return False
        _active_requests[request_id] = context
        return True


def cancel_request(request_id: str) -> bool:
    """Signal cancellation for an active scan. Returns True if found.

    P0.13: Uses get(), NOT pop(). The context stays in the registry
    until the scan's own finally-block calls unregister_request().
    Removing the context here would create a race: a new scan could
    register the same ID, and the old scan's finally would then
    unregister the new scan's context.
    """
    with _request_lock:
        ctx = _active_requests.get(request_id)
    if ctx is not None:
        ctx.cancel()
        return True
    return False


def unregister_request(request_id: str, expected: 'ScanContext | None' = None) -> None:
    """Remove a completed scan from the registry.

    P0.13: When `expected` is provided, only removes the entry if
    the registered context IS the expected one. This prevents a
    late-finishing scan from accidentally unregistering a newer
    scan that reused the same request_id.
    """
    with _request_lock:
        if expected is not None:
            current = _active_requests.get(request_id)
            if current is not expected:
                return  # identity mismatch — don't touch
        _active_requests.pop(request_id, None)
