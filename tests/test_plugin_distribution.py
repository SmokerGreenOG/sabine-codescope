"""Check host identity and the exact offline contract independently of site packages."""

import hashlib
import os
import subprocess
import sys
from importlib.metadata import distribution
from pathlib import Path

import pytest

from sabine_codescope import plugin


def test_pinned_sources():
    vendor = Path(plugin.__file__).parent / "_vendor"
    for name, digest in {
        "sabine_tool_api.py": "0062c01cd04cfd2bee93e69d0c11e8cdb29e4ab27b03c4209c6030d1b5a32f69",
        "LICENSE.sabine-tool-api": "12ec11b581be71b248001022a8b2fa58dfb988a0bcb3bb624a8463a97b8505c1",
    }.items():
        path = vendor / name
        if name.startswith("LICENSE") and not path.exists():
            files = distribution("sabine-codescope").files or ()
            license_file, = (f for f in files if f.name == name and "licenses" in f.parts)
            path = license_file.locate()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest


@pytest.mark.parametrize("mode", ["offline", "host", "broken"])
def test_api_resolution(mode, tmp_path):
    vendor = Path(plugin.__file__).parent / "_vendor"
    host = tmp_path / "sabine_tool_api.py"
    if mode == "host":
        host.write_bytes((vendor / host.name).read_bytes())
    if mode == "broken":
        host.write_text("import missing_host_dependency")
    code = """
import sys
sys.path.insert(0, sys.argv[1])
from sabine_codescope import plugin
if sys.argv[2] == "host":
    import sabine_tool_api as api
else:
    from sabine_codescope._vendor import sabine_tool_api as api
    assert "sabine_tool_api" not in sys.modules
assert plugin.ToolRequest is api.ToolRequest
assert isinstance(plugin.create_plugin().execute(api.ToolRequest("version")), api.ToolResult)
"""
    result = subprocess.run(
        [sys.executable, "-S", "-c", code, str(vendor.parent.parent), mode],
        check=False, cwd=tmp_path, capture_output=True, text=True, timeout=30,
        env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"},
    )
    if mode == "broken":
        assert result.returncode and "No module named 'missing_host_dependency'" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
