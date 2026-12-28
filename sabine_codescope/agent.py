"""Fail-closed boundary between model proposals and host-owned staging."""

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .graph import Project


class EditRejected(ValueError):
    """The host must discard the proposal. No source bytes are included."""

    def __init__(self, decision):
        self.decision = decision
        super().__init__("edit rejected: " + decision["reason"])


@dataclass(frozen=True)
class AgentTask:
    """The trusted host sets the original symbol once and retains this object."""

    project: "Project"
    original_symbol: str

    def __post_init__(self):
        if not isinstance(self.original_symbol, str) or not self.original_symbol.strip():
            raise ValueError("missing original symbol")

    @classmethod
    def from_host(cls, root):
        """Use host-owned task settings, never the model's most recent lookup."""
        from .index import open_index

        expected = os.environ.get("CODESCOPE_EDIT_ROOT")
        symbol = os.environ.get("CODESCOPE_EDIT_SYMBOL")
        if not expected or not symbol or not Path(expected).is_absolute():
            raise ValueError("missing host edit task")
        if Path(root).resolve(strict=True) != Path(expected).resolve(strict=True):
            raise ValueError("wrong edit root")
        return cls(open_index(root, allowed_root=expected), symbol)

    def review(self, path, candidate):
        """Return structural evidence only. A refusal always raises EditRejected."""
        if type(path) is not str or type(candidate) is not bytes:
            raise TypeError("expected an indexed path and immutable bytes")
        decision = self.project.review_symbol_edit(self.original_symbol, path, candidate)
        if not decision["complete"] or decision["matches"] is not True:
            raise EditRejected(decision)
        return decision

    def plan_return(self, *, mode="adaptive", mask_constant=False, context_bytes=16384,
                    output_limit=16384, previous_truncated=False, _priority=None):
        """Plan a request locally without contacting a model or exposing hidden checks."""
        from .repair import _target
        from .repair_context import plan_return

        if type(mask_constant) is not bool or type(previous_truncated) is not bool:
            raise ValueError("expected boolean flags")
        return plan_return(self, _target(self, mask_constant), mode, context_bytes,
                           output_limit, previous_truncated, priority=_priority)

    def repair_diagnostic(self, validate, stage, *, privacy_review=None, redact_sensitive=False, site=None):
        """Review one diagnostic, optionally scoped to an indexed (path, literal line)."""
        from ._diagnostic import repair_diagnostic
        return repair_diagnostic(self, validate, stage, privacy_review=privacy_review,
                                 redact_sensitive=redact_sensitive, site=site)

    def repair_interpolation(self, validate, stage, *, review, context_review=None, repair_policy=None):
        """Check a diagnostic or structurally supported value with mandatory host review."""
        from ._diagnostic import repair_interpolation
        return repair_interpolation(self, validate, stage, review, context_review, repair_policy)

    def repair_keyword(self, validate, stage):
        """Check a single static call mismatch, then require independent host validation."""
        from ._keyword_repair import repair_keyword
        return repair_keyword(self, validate, stage)

    def infer_return(self, validate, stage, *, examples, context_bytes=16384):
        """Infer from trusted observations only. Never invoke a proposer."""
        from .repair import repair_return
        return repair_return(self, None, validate, stage, 0, examples, True,
                             "adaptive", context_bytes, offline=True)

    def repair_return(self, propose, validate, stage, *, attempts=1, examples=(), mask_constant=False,
                      context_mode=None, context_bytes=16384, output_limit=16384):
        """Default to adaptive text. Use legacy for target-only text or a named plan mode."""
        from .repair import repair_return

        return repair_return(self, propose, validate, stage, attempts, examples, mask_constant,
                             context_mode, context_bytes, output_limit)

    def submit(self, path, candidate, stage):
        """Only forward checked, immutable bytes to a trusted isolated staging callback."""
        decision = self.review(path, candidate)
        return stage(path, candidate, decision)


def review_agent_edit(root, path, proposal):
    """Review a host-staged candidate by digest, keeping source out of process arguments."""
    from .index import _read
    from .security_cache import default_cache_root

    if not isinstance(proposal, str) or not re.fullmatch("[0-9a-f]{64}", proposal):
        raise ValueError("invalid proposal identifier")
    task = AgentTask.from_host(root)
    cache = default_cache_root().resolve(strict=True)
    file = cache / "proposals" / (proposal + ".candidate")
    if file.is_relative_to(task.project.root) or file.resolve(strict=True) != file:
        raise ValueError("unsafe proposal location")
    info = file.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 1_000_000:
        raise ValueError("invalid proposal file")
    data = _read(cache, file, info.st_size)
    if hashlib.sha256(data).hexdigest() != proposal:
        raise ValueError("proposal digest mismatch")
    return task.review(path, data)
