"""Small signed state files in a host-controlled directory, never in the checkout."""

import json
import os
import tempfile
from pathlib import Path

from . import security_cache as security

SCHEMA = 2
ALGORITHM = "retrieval-2"
LIMIT = 2_000_000
POLICIES = ("stable", "direct", "callers", "closure", "balanced", "calls")
FAILURES = frozenset({
    "missing_context", "incorrect_context", "excessive_context", "stale_cache",
    "incomplete_index", "unresolved_dependency", "ranking", "unsupported",
    "validation_limit", "model_error", "unknown", "regression", "recovery",
})


def empty(project):
    return dict(schema=SCHEMA, algorithm=ALGORITHM, project=project, snapshot="",
                active={}, previous={}, history=[], failures={}, day=0, spent=0.0,
                last=0.0, cycles=0, serial=0, cache_policy="weighted", stats={}, blocked=[], feedback=[])


def validate(data, project):
    if data["project"] != project or data["algorithm"] not in (ALGORITHM, "retrieval-1"):
        raise ValueError("incompatible learning state")
    if data["algorithm"] != ALGORITHM:
        data.update(algorithm=ALGORITHM, snapshot="", active={}, previous={}, blocked=[],
                    feedback=[], cache_policy="weighted", stats={}, last=0.0)
    if data["schema"] == 1:
        data = {**empty(project), **data, "schema": SCHEMA, "active": {}, "previous": {}}
    template = empty(project)
    if (data["cache_policy"] not in ("weighted", "lru") or data["schema"] != SCHEMA or data.keys() != template.keys()
            or any(type(data[k]) is not type(v) for k, v in template.items())
            or len(data["history"]) > 256 or len(data["feedback"]) > 256
            or not set(data["failures"]) <= FAILURES):
        raise ValueError("invalid learning state")
    for group in ("active", "previous"):
        if any(not isinstance(k, str) or v not in POLICIES for k, v in data[group].items()):
            raise ValueError("unknown strategy")
    return data


class Store:
    def __init__(self, root, directory):
        self.project = security.project_cache_key(root)
        base = (Path(directory) if directory else security.default_cache_root() / "learning").resolve()
        key = security.key_path_for(base if directory else None)
        self.key = key.with_name(key.name + ".learning")
        self.path = base / (self.project + ".learn")
        self.lock = self.path.with_suffix(".lock")
        for p in (self.path, self.lock, self.key):
            if p.is_symlink() or p.resolve().is_relative_to(root):
                raise ValueError("learning storage must be trusted and outside the project")

    def guard(self):
        return security._CacheFileLock(self.lock, timeout=2)

    def decode(self, raw):
        if type(raw) is not bytes or len(raw) > LIMIT:
            raise ValueError("invalid learning export")
        try:
            obj = json.loads(raw)
            key = security._read_key_file(self.key)
            if not key or not isinstance(obj, dict) or not security._verify_payload(key, obj):
                raise ValueError("unverified learning state")
            del obj["integrity"]
            return validate(obj, self.project)
        except (KeyError, TypeError, RecursionError, UnicodeError) as exc:
            raise ValueError("malformed learning state") from exc

    def load(self):
        try:
            with self.path.open("rb") as f:
                return self.decode(f.read(LIMIT + 1))
        except FileNotFoundError:
            return empty(self.project)
        except ValueError:
            state = empty(self.project)
            state["failures"]["recovery"] = 1
            return state

    def encode(self, state):
        validate(state, self.project)
        key = security._load_or_create_key(self.key)
        raw = security._canonical_bytes(dict(state, integrity=security._sign_payload(key, state)))
        if len(raw) > LIMIT:
            raise ValueError("learning state exceeds limit")
        return raw

    def save(self, state):
        raw = self.encode(state)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".learning-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self.path)
        finally:
            Path(tmp).unlink(missing_ok=True)
