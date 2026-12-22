"""Optional installed-wheel integration check. Writes only in a temporary fixture."""

import json
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from toolcase_core import plugins


def run():
    plugins.loaded_plugins(refresh=True, trusted_plugins=["codescope"])
    from toolcase_core.mcp_server import ToolCaseMcpServer

    server = ToolCaseMcpServer(allow_write_tools=["codescope_baseline_save"])

    def invoke(method, **params):
        response = server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        )
        assert "result" in response
        return response["result"]

    def call(name, **arguments):
        result = invoke("tools/call", name=name, arguments=arguments)
        assert not result["isError"]
        payload = result["structuredContent"]
        assert payload["schema"] == "toolcase.result/v1" and payload["tool"] == name
        assert payload["exit_code"] == 0
        return payload

    invoke("initialize")
    names = {t["name"] for t in invoke("tools/list")["tools"]}
    assert "codescope_suppress_add" not in names and "codescope_baseline_save" in names
    status = call("codescope_status")
    assert status["data"]["codescope"]["version"] == version("sabine-codescope")
    with TemporaryDirectory() as folder:
        root = Path(folder)
        secret = "sample-value-" + "1234567890"
        (root / "app.py").write_text(f'DATABASE_PASSWORD = "{secret}"\n', encoding="utf-8")
        analysis = call("codescope_analyze", target=folder, detail="findings", limit=5)
        assert analysis["status"] in {"ok", "findings"}
        assert 1 <= len(analysis["findings"]) <= 5 and secret not in json.dumps(analysis)
        baseline = root / ".codescope-baseline.json"
        assert not baseline.exists()
        assert call("codescope_baseline_save", target=folder)["data"]["saved"]
        assert baseline.exists() and secret not in baseline.read_text(encoding="utf-8")
    print("MCP smoke passed", version("sabine-codescope"), version("toolcase"))


if __name__ == "__main__":
    run()
