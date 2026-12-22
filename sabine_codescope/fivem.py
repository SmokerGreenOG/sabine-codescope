"""Literal-only FiveM observations. No resource execution."""

import re
from bisect import bisect_right
from fnmatch import fnmatchcase
from pathlib import PurePosixPath

KINDS = {
    "RegisterNetEvent": "network",
    "RegisterServerEvent": "network",
    "AddEventHandler": "handler",
    "TriggerEvent": "event",
    "TriggerServerEvent": "server_event",
    "TriggerClientEvent": "client_event",
    "RegisterCommand": "command",
    "RegisterNUICallback": "nui",
    "RegisterServerCallback": "callback",
    "CreateCallback": "callback",
    "TriggerCallback": "invoke",
    "RegisterNuiCallbackType": "nui",
    "TriggerServerCallback": "invoke",
    "exports": "export",
    "export": "export",
    "server_export": "export",
    "dependency": "resource",
    "ui_page": "page",
}
_LITERAL = re.compile(r"""\b(\w+)\s*\(?\s*['"]([\w.:/-]{1,160})['"]""")
_USE = re.compile(r"""exports(?:\[['"]([\w-]+)['"]\]|\.(\w+))[:.](\w+)""")
_SCRIPT = re.compile(r"""\b(client|server|shared)_scripts?\s*(\{[^}]*\}|['"][^'"]+['"])""")


def observations(text, manifest):
    # Preserve source lines while removing common Lua comments.
    text = re.sub(r"--\[(=*)\[.*?\]\1\]", lambda m: "\n" * m[0].count("\n"), text, flags=re.DOTALL)
    text = re.sub(r"--[^\n]*", "", text)
    items = []
    for line, raw in enumerate(text.splitlines(), 1):
        code = raw.split("--")[0]
        for op, value in _LITERAL.findall(code):
            if op in KINDS:
                items.append([KINDS[op], value, line])
        for a, b, name in _USE.findall(code):
            items.append(["use", (a or b) + ":" + name, line])
        for name in re.findall(
            r"\b(?:FROM|UPDATE|INTO|JOIN)\s+" + chr(96) + r"?(\w+)", code, re.IGNORECASE
        ):
            items.append(["sql", name, line])
        for name in re.findall(r"GetConvar\w*\(['\"]([\w.-]+)", code):
            items.append(["config", name, line])
    if manifest:
        breaks = [i for i, c in enumerate(text) if c == "\n"]
        for match in re.finditer(r"\b(dependencies|exports|server_exports)\s*\{([^}]*)\}", text):
            kind = "resource" if match[1] == "dependencies" else "export"
            for value in re.finditer(r"""['"]([\w.-]+)['"]""", match[2]):
                items.append(
                    [kind, value[1], 1 + bisect_right(breaks, match.start(2) + value.start())]
                )
        for match in _SCRIPT.finditer(text):
            for path in re.findall(r"""['"]([\w./*-]+)['"]""", match[2]):
                items.append([match[1], path, bisect_right(breaks, match.start()) + 1])
    return items


def script_matches(pattern, paths):
    """Match one relative manifest pattern, with ** spanning zero or more folders."""
    parts = PurePosixPath(pattern).parts
    if ".." in parts or len(parts) > 64:
        return
    for path in paths:
        names = PurePosixPath(path).parts
        positions = {0}
        for part in parts:
            if not positions:
                break
            if part == "**":
                positions = set(range(min(positions), len(names) + 1))
            else:
                positions = {
                    i + 1 for i in positions if i < len(names) and fnmatchcase(names[i], part)
                }
        if len(names) in positions:
            yield path


def review(files, forward, reverse, missing):
    """Report hypotheses only. Inventories need not contain every resource."""
    findings = []
    signals = []
    seen = set()
    roles = {}
    for group in forward.values():
        for edge in group:
            role = edge["kind"]
            if role in {"client", "server", "shared"}:
                path = edge["target"]
                roles[path] = role if roles.get(path, role) == role else "shared"
    for path, row in files.items():
        for kind, name, line in row["signals"]:
            role = roles.get(path, "unknown")
            item = {
                "file": path,
                "line": line,
                "kind": kind,
                "name": name,
                "role": role,
                "confidence": "low",
            }
            signals.append(item)
            if kind in {"handler", "network", "nui"}:
                if (path, kind, name) in seen:
                    findings.append(dict(item, reason="possible duplicate registration"))
                seen.add((path, kind, name))
            if kind == "network" and role == "server":
                findings.append(
                    dict(item, reason="review server authorization and payload validation")
                )
    for edge in missing:
        if edge["kind"] in {
            "resource",
            "page",
            "script",
            "client",
            "server",
            "shared",
            "network",
            "invoke",
            "use",
            "event",
            "server_event",
            "client_event",
            "fetch",
        }:
            findings.append(dict(edge, reason="literal target not found in snapshot"))
    for group in reverse.values():
        for edge in group:
            expected = {"server_event": "server", "client_event": "client"}.get(edge["kind"])
            actual = roles.get(edge["target"])
            if expected and actual in {"client", "server"} and actual != expected:
                findings.append(dict(edge, reason="possible client/server mismatch"))
    return {"observations": signals, "findings": findings}
