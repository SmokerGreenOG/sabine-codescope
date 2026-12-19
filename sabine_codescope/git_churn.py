"""
Git churn analysis — identifies risky/hot files based on change frequency.
Uses git CLI via subprocess. P0.11: cancellable via ScanContext.

Reliability notes (v2.3):
- Git failures produce explicit warnings instead of silently returning zeros
  (empty repositories are common and reported per-command).
- Dotfiles/paths in .github etc. are included in churn counts.
- UTF-8 decoding with replacement avoids Windows locale crashes.
- core.quotepath=false keeps non-ASCII paths readable.
Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
import re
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
        days: Analysis window in days (>= 0).
        context: Optional ScanContext for cooperative cancellation.

    Returns:
        {"hot_files": [...], "churn_rate": float, "risk_score": int, ...}

    Raises:
        RuntimeError: If the project root is not a git repository, git is not
            installed, or a git command times out.
        ValueError: If days is negative.
        ScanCancelledError: If the scan context is cancelled.
        ScanTimeoutError: If the scan context deadline is exceeded.
    """
    root = Path(project_root)
    if not (root / ".git").exists():
        raise RuntimeError("Not a git repository")
    if days < 0:
        raise ValueError("days must be >= 0")

    warnings: list[dict] = []

    # P0.15: Cooperative git — communicate() in a loop to drain pipes.
    # Using poll() without reading stdout/stderr causes deadlocks when
    # the child produces output exceeding the pipe buffer (~64KB).
    # communicate() reads both pipes during each timeout slice.
    def _git(args: list[str], timeout_s: float = 30) -> str:
        if context:
            context.checkpoint()

        try:
            proc = subprocess.Popen(
                ["git", "-c", "core.quotepath=false"] + args, cwd=str(root),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace",
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                "git executable not found; install Git to enable git churn analysis"
            ) from exc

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
                err_lines = (stderr or "").strip().splitlines()
                detail = err_lines[-1][:200] if err_lines else f"exit code {proc.returncode}"
                warnings.append({
                    "module": "git_churn",
                    "command": "git " + " ".join(args[:2]),
                    "error": detail,
                })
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

    # Most changed files (churn). Dotfiles (.gitignore, .github/...) count too.
    output = _git(["log", f"--since={since}", "--pretty=format:", "--name-only"])
    file_changes = defaultdict(int)
    for line in output.split('\n'):
        line = line.strip()
        if line:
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
        "warnings": warnings,
    }
