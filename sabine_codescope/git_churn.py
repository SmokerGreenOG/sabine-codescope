"""
Git churn analysis — identifies risky/hot files based on change frequency.
Uses git CLI via subprocess. P0.11: cancellable via ScanContext.
Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
import subprocess
import time
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sabine_codescope.context import ScanContext


def analyze(project_root: str, days: int = 90,
            context: 'ScanContext | None' = None) -> dict:
    """Analyze git history for file churn and risk indicators.

    Args:
        project_root: Path to the project root.
        days: Analysis window in days.
        context: Optional ScanContext for cooperative cancellation.

    Returns:
        {"hot_files": [...], "churn_rate": float, "risk_score": int, ...}

    Raises:
        RuntimeError: If the project root is not a git repository.
        ScanCancelledError: If the scan context is cancelled.
        ScanTimeoutError: If the scan context deadline is exceeded.
    """
    root = Path(project_root)
    if not (root / ".git").exists():
        raise RuntimeError("Not a git repository")

    # P0.15: Cooperative git — communicate() in a loop to drain pipes.
    # Using poll() without reading stdout/stderr causes deadlocks when
    # the child produces output exceeding the pipe buffer (~64KB).
    # communicate() reads both pipes during each timeout slice.
    def _git(args: list[str], timeout_s: float = 30) -> str:
        if context:
            context.checkpoint()

        proc = subprocess.Popen(
            ["git"] + args, cwd=root,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )

        deadline = time.monotonic() + timeout_s
        stdout = ""
        stderr = ""

        try:
            while True:
                if context:
                    context.checkpoint()
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"git {args[0]} timed out after {timeout_s}s"
                    )
                try:
                    stdout, stderr = proc.communicate(timeout=0.1)
                    break  # process finished
                except subprocess.TimeoutExpired:
                    continue  # still running, pipes have been drained

            if proc.returncode != 0:
                return ""
            return stdout.strip() if stdout else ""

        finally:
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass

    since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")

    # Most changed files (churn)
    output = _git(["log", f"--since={since}", "--pretty=format:", "--name-only"])
    file_changes = defaultdict(int)
    for line in output.split('\n'):
        line = line.strip()
        if line and not line.startswith('.'):
            file_changes[line] += 1

    hot_files = sorted(file_changes.items(), key=lambda x: -x[1])[:20]

    # Authors — P0.14: add HEAD to ensure consistent range
    authors = _git(["shortlog", "-s", "-n", f"--since={since}", "HEAD"])
    author_count = len(authors.split('\n')) if authors else 0

    # Commit frequency
    commit_count = _git(["rev-list", "--count", f"--since={since}", "HEAD"])
    commit_count = int(commit_count) if commit_count.isdigit() else 0

    # Bug-fix rate
    bug_commits = _git(["log", f"--since={since}", "--oneline", "--extended-regexp",
                        "--grep=fix|bug|hotfix|patch"])
    bug_count = len(bug_commits.split('\n')) if bug_commits else 0

    # Deleted lines churn — P0.14: also count insertions-only / deletions-only
    diff_output = _git(["log", f"--since={since}", "--shortstat"])
    total_insertions = 0
    total_deletions = 0
    import re
    for line in diff_output.split('\n'):
        m_ins = re.search(r'(\d+) insertion', line)
        m_del = re.search(r'(\d+) deletion', line)
        if m_ins:
            total_insertions += int(m_ins.group(1))
        if m_del:
            total_deletions += int(m_del.group(1))

    # Risk score (0-100)
    risk = 0
    if commit_count > 100: risk += 20
    elif commit_count > 50: risk += 10
    if bug_count > commit_count * 0.2: risk += 25
    elif bug_count > commit_count * 0.1: risk += 15
    if total_deletions > total_insertions * 2: risk += 15
    if len(hot_files) > 0:
        avg_changes = sum(c for _, c in hot_files) / len(hot_files)
        if avg_changes > 10: risk += 20
        elif avg_changes > 5: risk += 10

    risk = min(100, risk)
    risk_level = "LOW" if risk < 30 else "MEDIUM" if risk < 60 else "HIGH"

    return {
        "hot_files": [{"file": f, "changes": c} for f, c in hot_files],
        "churn_rate": commit_count / max(days, 1),
        "risk_score": risk,
        "risk_level": risk_level,
        "total_commits": commit_count,
        "bug_commits": bug_count,
        "bug_rate": round(bug_count / max(commit_count, 1), 3),
        "authors": author_count,
        "insertions": total_insertions,
        "deletions": total_deletions,
        "period_days": days,
    }
