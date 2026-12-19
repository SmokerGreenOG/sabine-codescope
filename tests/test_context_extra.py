"""ScanContext, module isolation and request registry tests."""
import threading
import time

import pytest

from sabine_codescope import context as ctxmod
from sabine_codescope.context import (
    ModuleExecution, ScanCancelledError, ScanContext, ScanTimeoutError,
    cancel_request, register_request, run_module, unregister_request,
)


def test_exception_payloads():
    c = ScanCancelledError("r1")
    assert c.request_id == "r1" and "r1" in str(c)
    t = ScanTimeoutError("r2", 12.5)
    assert t.request_id == "r2" and t.deadline == 12.5 and "12.5" in str(t)


def test_context_checkpoint_and_flags():
    ctx = ScanContext(request_id="a")
    assert ctx.is_cancelled is False and ctx.is_expired is False
    ctx.checkpoint()  # no-op
    ctx.cancel()
    assert ctx.is_cancelled is True
    with pytest.raises(ScanCancelledError):
        ctx.checkpoint()

    expired = ScanContext(request_id="b", deadline=time.monotonic() - 1)
    assert expired.is_expired is True
    with pytest.raises(ScanTimeoutError):
        expired.checkpoint()

    future = ScanContext(request_id="c", deadline=time.monotonic() + 60)
    assert future.is_expired is False
    future.checkpoint()
    assert isinstance(future.cancel_event, threading.Event)


def test_module_execution_factories():
    ok = ModuleExecution.success("m", {"x": 1}, duration_ms=1.5,
                                 files_processed=3, bytes_processed=10)
    assert (ok.status, ok.result, ok.duration_ms, ok.files_processed, ok.bytes_processed) == \
        ("success", {"x": 1}, 1.5, 3, 10)
    bad = ModuleExecution.failure("m", error_type="ValueError", error_message="x", duration_ms=2)
    assert (bad.status, bad.error_type, bad.error_message, bad.duration_ms) == \
        ("failure", "ValueError", "x", 2)
    skip = ModuleExecution.skipped("m", "reason")
    assert (skip.status, skip.error_message) == ("skipped", "reason")


def test_run_module_success_and_context_forwarding():
    seen = {}

    def callback(a, *, context=None, flag=False):
        seen["a"] = a
        seen["flag"] = flag
        seen["ctx"] = context
        return {"files_processed": 4, "bytes_processed": 99}

    ctx = ScanContext(request_id="rm")
    out = run_module("mod", callback, 7, context=ctx, flag=True)
    assert out.status == "success"
    assert out.result["files_processed"] == 4
    assert out.files_processed == 4 and out.bytes_processed == 99
    assert out.duration_ms >= 0
    assert seen == {"a": 7, "flag": True, "ctx": ctx}

    out2 = run_module("mod", lambda: {"files_analyzed": 9})
    assert out2.files_processed == 9 and out2.bytes_processed == 0

    out3 = run_module("mod", lambda: ["not", "a", "dict"])
    assert out3.status == "success" and out3.files_processed == 0


def test_run_module_failure_isolation_and_propagation():
    def boom():
        raise ValueError("kapot")

    failed = run_module("m", boom)
    assert failed.status == "failure"
    assert failed.error_type == "ValueError"
    assert failed.error_message == "kapot"
    assert failed.result is None

    ctx = ScanContext(request_id="cancelled")
    ctx.cancel()
    called = []
    with pytest.raises(ScanCancelledError):
        run_module("m", lambda **kw: called.append(1), context=ctx)
    assert called == []

    def cancel_midway(context=None):
        raise ScanCancelledError("inner")

    with pytest.raises(ScanCancelledError):
        run_module("m", cancel_midway, context=ScanContext(request_id="x"))

    def timeout_midway(context=None):
        raise ScanTimeoutError("inner", 1.0)

    with pytest.raises(ScanTimeoutError):
        run_module("m", timeout_midway, context=ScanContext(request_id="x"))


def test_registry_lifecycle_and_identity_guard():
    rid = "test-registry-1"
    c1 = ScanContext(request_id=rid)
    assert register_request(rid, c1) is True
    assert register_request(rid, ScanContext(request_id=rid)) is False
    assert ctxmod._active_requests[rid] is c1

    assert cancel_request(rid) is True
    assert c1.is_cancelled is True
    # cancel_request leaves the entry in place until unregister.
    assert rid in ctxmod._active_requests
    assert cancel_request("missing") is False

    other = ScanContext(request_id=rid)
    unregister_request(rid, expected=other)
    assert ctxmod._active_requests[rid] is c1  # mismatch: untouched
    unregister_request(rid, expected=c1)
    assert rid not in ctxmod._active_requests
    unregister_request(rid)  # idempotent
    assert cancel_request(rid) is False
