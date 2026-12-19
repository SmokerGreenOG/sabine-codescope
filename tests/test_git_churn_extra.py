"""Git churn tests against real temporary repositories plus failure doubles."""
import pathlib
import shutil
import subprocess
import tempfile

import pytest

from sabine_codescope import git_churn
from sabine_codescope.context import ScanCancelledError, ScanContext

GIT = shutil.which("git")
pytestmark = pytest.mark.skipif(GIT is None, reason="git executable not available")


def _run(cwd, *args):
    subprocess.run([GIT, *args], cwd=str(cwd), check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def _repo() -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_git_"))
    _run(root, "init", "-q")
    _run(root, "config", "user.email", "tester@example.invalid")
    _run(root, "config", "user.name", "Tester")
    _run(root, "config", "commit.gpgsign", "false")
    return root


def _commit(root, message, files: dict):
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _run(root, "add", "-A")
    _run(root, "commit", "-q", "-m", message)


def test_not_a_repo_and_negative_days():
    empty = pathlib.Path(tempfile.mkdtemp())
    with pytest.raises(RuntimeError, match="Not a git repository"):
        git_churn.analyze(str(empty))
    root = _repo()
    with pytest.raises(ValueError, match="days must be >= 0"):
        git_churn.analyze(str(root), days=-1)


def test_empty_repository_reports_warnings_not_crash():
    root = _repo()
    result = git_churn.analyze(str(root))
    assert result["total_commits"] == 0
    assert result["hot_files"] == []
    assert result["authors"] == 0
    assert result["bug_commits"] == 0
    assert result["churn_rate"] == 0
    assert result["risk_score"] == 0 and result["risk_level"] == "LOW"
    assert result["warnings"], "failed git commands must be surfaced"
    for warning in result["warnings"]:
        assert warning["module"] == "git_churn"
        assert warning["command"].startswith("git ")
        assert warning["error"]


def test_real_history_metrics_and_risk():
    root = _repo()
    _commit(root, "initial add", {
        "a.py": "print(1)\n",
        "b.py": "".join(f"line {i}\n" for i in range(30)),
        "café.txt": "accent\n",
    })
    _commit(root, "fix bug in a", {
        "a.py": "print(1)\nprint(2)\n",
        "b.py": "line 0\n",
    })
    _commit(root, "hotfix cleanup", {
        "a.py": "print(1)\nprint(2)\nprint(3)\n",
    })
    result = git_churn.analyze(str(root), days=90)
    assert result["total_commits"] == 3
    assert result["bug_commits"] == 2
    assert result["bug_rate"] == round(2 / 3, 3)
    assert result["authors"] == 1
    assert result["insertions"] > 0 and result["deletions"] >= 29
    hot = {h["file"]: h["changes"] for h in result["hot_files"]}
    assert hot["a.py"] == 3
    assert hot["b.py"] == 2
    assert "café.txt" in hot  # core.quotepath=false keeps unicode paths readable
    assert result["hot_files"][0]["file"] == "a.py"
    assert result["churn_rate"] == pytest.approx(3 / 90)
    assert result["period_days"] == 90
    # >20% bug commits (+25) => 25 LOW (<30)
    assert result["risk_score"] == 25
    assert result["risk_level"] == "LOW"
    assert result["warnings"] == []


def test_zero_day_window_and_second_author():
    root = _repo()
    _commit(root, "feat: one", {"x.py": "x = 1\n"})
    for i in range(11):
        _commit(root, f"feat: change {i}", {"x.py": f"x = {i + 2}\n"})
    result = git_churn.analyze(str(root), days=365)
    assert result["total_commits"] == 12
    assert result["period_days"] == 365
    assert result["churn_rate"] == pytest.approx(12 / 365)
    hot = result["hot_files"][0]
    assert hot["file"] == "x.py" and hot["changes"] == 12
    # avg changes 12 > 10 => +20; no bug commits, no deletions => risk 20 LOW
    assert result["risk_score"] == 20 and result["risk_level"] == "LOW"


def test_cancelled_context_stops_before_git_runs():
    root = _repo()
    ctx = ScanContext(request_id="git")
    ctx.cancel()
    with pytest.raises(ScanCancelledError):
        git_churn.analyze(str(root), context=ctx)


def test_missing_git_executable(monkeypatch):
    root = _repo()

    def no_git(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(git_churn.subprocess, "Popen", no_git)
    with pytest.raises(RuntimeError, match="git executable not found"):
        git_churn.analyze(str(root))


def test_git_timeout_kills_process(monkeypatch):
    root = _repo()
    killed = {"kill": False, "wait": False}

    class FakeProc:
        returncode = None

        def communicate(self, timeout=None):
            raise subprocess.TimeoutExpired("git", timeout)

        def poll(self):
            return None

        def kill(self):
            killed["kill"] = True

        def wait(self, timeout=None):
            killed["wait"] = True
            return 0

    ticks = iter([0.0, 0.0, 1000.0, 2000.0, 3000.0])

    monkeypatch.setattr(git_churn.subprocess, "Popen", lambda *a, **k: FakeProc())
    monkeypatch.setattr(git_churn.time, "monotonic", lambda: next(ticks))
    with pytest.raises(RuntimeError, match="timed out after 30s"):
        git_churn.analyze(str(root))
    assert killed == {"kill": True, "wait": True}
