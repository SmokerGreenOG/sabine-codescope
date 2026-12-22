"""
Sabine CodeScope v2.3 — Public API exports.
Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from sabine_codescope.wrapper import analyze, quick_health, scan_security, find_dead_code, version, __version__ as _wrapper_version
from sabine_codescope import report
from sabine_codescope import inventory
from sabine_codescope import context
from sabine_codescope import fingerprint
from sabine_codescope import suppression
from sabine_codescope import baseline

__version__ = _wrapper_version
__all__ = ["analyze", "quick_health", "scan_security", "find_dead_code", "version",
           "report", "inventory", "context", "fingerprint", "suppression", "baseline",
           "__version__"]

from .index import build_index, update_index, open_index
from .graph import compare_snapshots
from .agent import AgentTask, EditRejected, review_agent_edit
from .revisions import compare_revisions

__all__ += ["AgentTask", "EditRejected", "review_agent_edit", "build_index", "update_index", "open_index", "compare_snapshots", "compare_revisions"]

from .repair_context import RepairPlan, RepairResponse

__all__ += ["RepairPlan", "RepairResponse"]
