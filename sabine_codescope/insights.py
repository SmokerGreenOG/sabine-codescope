"""Optional presentation of structural observations, with no legacy schema changes."""

import html
import json
from urllib.parse import quote


def _observations(result):
    for group in ("violations", "findings", "unresolved", "evidence", "edges"):
        for row in result.get(group, ()):
            path = row.get("source") or row["file"]
            yield (
                group + "." + row["kind"],
                path,
                row["line"],
                row.get("reason") or row.get("target") or "unresolved reference",
            )
    for group in ("large", "hotspots"):
        for path in result.get(group, ()):
            yield (group, path, 1, "review module")


def render(result, format):
    if format == "json":
        return json.dumps(result, separators=(",", ":"))
    if format == "markdown":
        lines = ["# CodeScope observations", "", f"Status: {result['status']}", ""]
        for rule, path, line, message in _observations(result):
            text = f"{rule} | {path}:{line} | {message}".replace("\n", " ").replace("\r", " ")
            lines.append("<pre>" + html.escape(text) + "</pre>")
        for cycle in result.get("cycles", ()):
            lines.append("<pre>Cycle: " + html.escape(cycle) + "</pre>")
        return "\n".join(lines)
    if format != "sarif":
        raise ValueError("invalid format")
    rows = []
    for rule, path, line, message in _observations(result):
        rows.append(
            {
                "ruleId": rule,
                "level": "note",
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(path)},
                            "region": {"startLine": line},
                        }
                    }
                ],
            }
        )
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Sabine CodeScope"}},
                    "invocations": [{"executionSuccessful": result["complete"]}],
                    "results": rows,
                }
            ],
        }
    )
