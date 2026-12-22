"""Read bounded Git objects from trusted local repositories without checking out files."""

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path, PurePosixPath

from .context import ScanContext
from .facts import extract
from .graph import Project, compare_snapshots
from .index import GENERATED_DIRS, SOURCE
from .inventory import SKIP_DIRS, _source_package
from .security import _redact_secrets_from_text


def _git(root, context, args, limit, data=b""):
    executable = shutil.which("git")
    if not executable:
        raise ValueError("Git unavailable")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        GIT_ALLOW_PROTOCOL="",
        GIT_NO_LAZY_FETCH="1",
        GIT_TERMINAL_PROMPT="0",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_OPTIONAL_LOCKS="0",
    )
    context.checkpoint()
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as source:
        source.write(data)
        source.seek(0)
        with subprocess.Popen(
            [executable, "--no-replace-objects", "--no-pager", *args],
            cwd=root,
            env=env,
            stdin=source,
            stdout=output,
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                while proc.poll() is None:
                    context.checkpoint()
                    if os.fstat(output.fileno()).st_size > limit:
                        raise ValueError("Git output exceeds budget")
                    time.sleep(0.01)
            finally:
                if proc.poll() is None:
                    proc.kill()
            if proc.returncode:
                raise ValueError("local revision or Git object unavailable")
        output.seek(0)
        result = output.read(limit + 1)
        if len(result) > limit:
            raise ValueError("Git output exceeds budget")
        return result


def _snapshot(root, ref, context, budget):
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./~^-]{0,255}", ref):
        raise ValueError("invalid Git revision")
    commit = (
        _git(root, context, ["rev-parse", "--verify", "--end-of-options", ref + "^{commit}"], 128)
        .strip()
        .decode("ascii")
    )
    tree = _git(root, context, ["ls-tree", "-rlz", commit], 16_000_000)
    entries = []
    total = 0
    records = tree.split(b"\0")
    packages = set()
    for raw in records:
        if raw.endswith(b"/__init__.py") and raw.startswith((b"100644 blob ", b"100755 blob ")):
            name = raw.split(b"\t", 1)[1].decode("utf8")
            packages.add(PurePosixPath(name).parent.parts)
    for raw in records:
        if not raw:
            continue
        meta, path = raw.split(b"\t", 1)
        mode, kind, oid, size = meta.split()
        name = path.decode("utf8")
        if _redact_secrets_from_text(name) != name:
            raise ValueError("sensitive path withheld")
        parts = PurePosixPath(name).parts
        if any(s.startswith(".") or (s in SKIP_DIRS and s != "build") or s in GENERATED_DIRS
               for s in parts):
            continue
        if "build" in parts[:-1] and (
            not name.endswith(".py") or not _source_package(parts[:-1], packages.__contains__)
        ):
            continue
        if mode not in (b"100644", b"100755") or kind != b"blob":
            raise ValueError("unsupported link or submodule in Git tree")
        ext = PurePosixPath(name).suffix.lower()
        if ext not in SOURCE:
            continue
        total += int(size)
        if int(size) > 1_000_000 or total > budget or len(entries) >= 100000:
            raise ValueError("revision exceeds scan policy")
        entries.append((name, ext, oid, int(size)))
    files = {}
    for i in range(0, len(entries), 128):
        chunk = entries[i : i + 128]
        payload = _git(
            root,
            context,
            ["cat-file", "--batch"],
            sum(size + 100 for _, _, _, size in chunk),
            b"".join(oid + b"\n" for _, _, oid, _ in chunk),
        )
        offset = 0
        for name, ext, oid, size in chunk:
            context.checkpoint()
            header = oid + b" blob " + str(size).encode() + b"\n"
            if not payload.startswith(header, offset):
                raise ValueError("invalid Git object")
            offset += len(header)
            blob = payload[offset : offset + size]
            code = blob.decode("utf-8-sig")
            offset += size + 1
            row = extract(code, ext, PurePosixPath(name).name == "fxmanifest.lua")
            if row.get("fallback"):
                raise ValueError("incomplete revision parse")
            files[name] = dict(row, size=size, sha256=hashlib.sha256(blob).hexdigest())
    return Project(
        root,
        files,
        {
            "created": commit,
            "methods": dict(Counter(r["method"] for r in files.values())),
            "warnings": ["source extensions only; heuristic references possible"],
        },
    )


def compare_revisions(
    root, before, after, *, timeout=60, max_bytes=64_000_000, allowed_root=None, context=None
):
    """Compare two commits or local branches using a bounded, source-only scan."""
    root = Path(root).resolve(strict=True)
    if not (root / ".git").exists() or (
        allowed_root and not root.is_relative_to(Path(allowed_root).resolve())
    ):
        raise ValueError("invalid repository root")
    start = time.monotonic()
    ctx = context or ScanContext("revisions", deadline=start + timeout)
    previous = _snapshot(root, before, ctx, max_bytes)
    current = _snapshot(root, after, ctx, max_bytes)
    result = compare_snapshots(previous, current)
    ctx.checkpoint()
    result.update(
        seconds=time.monotonic() - start,
        scope="supported source extensions",
        methods=current.header["methods"],
    )
    return result
