"""Inventory tests — policies, walk filters, links and permission failures."""
import os
import pathlib
import stat
import tempfile

from sabine_codescope import inventory
from sabine_codescope.context import ScanContext
from sabine_codescope.wrapper import ScanPolicy


def _root(files: dict) -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_"))
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


class FakeEntry:
    def __init__(self, path, name=None, *, symlink=False, isdir=False, isfile=True,
                 size=1, isfile_error=None, isdir_error=None, stat_error=None,
                 is_junction=None):
        self.path = str(path)
        self.name = name or pathlib.Path(path).name
        self._symlink = symlink
        self._isdir = isdir
        self._isfile = isfile
        self._size = size
        self._isfile_error = isfile_error
        self._isdir_error = isdir_error
        self._stat_error = stat_error
        self._is_junction = is_junction

    def is_symlink(self):
        return self._symlink

    def is_dir(self, follow_symlinks=True):
        if self._isdir_error:
            raise self._isdir_error
        return self._isdir

    def is_file(self, follow_symlinks=True):
        if self._isfile_error:
            raise self._isfile_error
        return self._isfile

    def is_junction(self):
        if callable(self._is_junction):
            return self._is_junction()
        if self._is_junction is not None:
            return self._is_junction
        return False

    def stat(self, follow_symlinks=True):
        if self._stat_error:
            raise self._stat_error
        if self._attrs is not None:
            return type("S", (), {"st_size": self._size,
                                  "st_file_attributes": self._attrs})()
        return type("S", (), {"st_size": self._size})()

    _attrs = None


def _state(root, **kwargs):
    defaults = dict(root=root, max_files=100_000, max_file_bytes=1_000_000,
                    max_total_bytes=5_000_000_000, follow_symlinks=False,
                    include_hidden=False)
    defaults.update(kwargs)
    return inventory._CollectState(**defaults)


def test_normal_collection_filters_and_languages():
    root = _root({
        "a.py": "x = 1\n", "pkg/b.py": "y = 2\n", "web/app.js": "let x;\n",
        "README.md": "doc\n", "blob.bin": "...", ".secret.py": "x",
        ".gitignore": "x", ".env": "K=V", ".github/ci.yml": "on: push\n",
        "node_modules/m.js": "x", "__pycache__/c.pyc": "x",
        "pkg/__pycache__/z.pyc": "x", "build/out.js": "x",
    })
    inv = inventory.collect_project_files(root, ScanPolicy())
    included = {f.relative: f for f in inv.included}
    assert "a.py" in included and "pkg/b.py" in included and "web/app.js" in included
    assert included["web/app.js"].language == "JavaScript"
    assert included["a.py"].ext == ".py"
    assert included["a.py"].size_bytes == (root / "a.py").stat().st_size
    assert "blob.bin" in included and included["blob.bin"].language == ""
    assert ".secret.py" not in included and ".gitignore" not in included
    assert ".env" not in included
    assert ".github/ci.yml" in included  # unknown dot-dirs are walked
    for skipped_dir in ("node_modules/m.js", "__pycache__/c.pyc",
                        "pkg/__pycache__/z.pyc", "build/out.js"):
        assert skipped_dir not in included
    assert inv.languages == {"Python": 2, "JavaScript": 1, "Markdown": 1,
                             "YAML": 1}
    assert list(inv.languages)[0] == "Python"  # descending count order
    assert inv.total_discovered == 6 and inv.truncated is False
    assert inv.errors == [] and inv.skipped == []
    assert inv.total_bytes == sum(f.size_bytes for f in inv.included)


def test_include_hidden_allows_env_and_dot_files():
    root = _root({".env": "K=V", ".hidden.py": "x", "ok.py": "x"})
    inv = inventory.collect_project_files(root, ScanPolicy(), include_hidden=True)
    names = {f.relative for f in inv.included}
    assert names == {".env", "ok.py"}
    # only .env is let through for hidden files; other dot-files stay excluded
    assert ".hidden.py" not in names


def test_root_permission_denied(monkeypatch):
    root = _root({"a.py": "x"})

    def denied(path):
        raise PermissionError("root")

    monkeypatch.setattr(inventory.os, "scandir", denied)
    inv = inventory.collect_project_files(root, ScanPolicy())
    assert inv.included == [] and inv.total_discovered == 0
    assert inv.truncated is True
    assert len(inv.errors) == 1
    assert "Permission denied reading root directory" in inv.errors[0]


def test_subdirectory_permission_denied(monkeypatch):
    root = _root({"ok.py": "x", "blocked/inside.py": "y"})
    real_scandir = os.scandir

    def picky(path):
        if pathlib.Path(path).name == "blocked":
            raise PermissionError("nope")
        return real_scandir(path)

    monkeypatch.setattr(inventory.os, "scandir", picky)
    inv = inventory.collect_project_files(root, ScanPolicy())
    assert [f.relative for f in inv.included] == ["ok.py"]
    assert [(s.relative, s.reason) for s in inv.skipped] == \
        [("blocked", inventory.SkipReason.PERMISSION_DENIED)]
    assert inv.truncated is True
    assert any("Permission denied reading directory: blocked" in e for e in inv.errors)


def test_file_and_total_size_policies():
    root = _root({"big.py": "x" * 50, "a.py": "x" * 10, "b.py": "x" * 10})
    inv = inventory.collect_project_files(root, ScanPolicy(max_file_bytes=20))
    reasons = {s.relative: s.reason for s in inv.skipped}
    assert reasons["big.py"] == inventory.SkipReason.TOO_LARGE
    assert {f.relative for f in inv.included} == {"a.py", "b.py"}
    assert inv.truncated is False

    inv = inventory.collect_project_files(
        root, ScanPolicy(max_file_bytes=20, max_total_bytes=15))
    reasons = {s.relative: s.reason for s in inv.skipped}
    assert reasons["big.py"] == inventory.SkipReason.TOO_LARGE
    assert len(inv.included) == 1 and inv.included[0].relative == "a.py"
    assert reasons["b.py"] == inventory.SkipReason.TOO_LARGE
    assert inv.truncated is True
    assert inv.total_bytes == 10


def test_max_files_truncates(monkeypatch):
    root = _root({"a.py": "1", "b.py": "2", "c.py": "3"})
    inv = inventory.collect_project_files(root, ScanPolicy(max_files=2))
    assert len(inv.included) == 2
    assert inv.truncated is True


def test_relative_path_and_extension_helpers():
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_rel_"))
    outside = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_out_")) / "x.py"
    assert inventory._rel_path(root / "a" / "b.py", root) == "a/b.py"
    assert inventory._rel_path(outside, root) == str(outside)
    assert inventory._get_ext("Makefile") == ""
    assert inventory._get_ext("A.PY") == ".py"
    assert inventory._get_ext("archive.tar.GZ") == ".gz"
    assert inventory._is_within_root(root, root) is True
    assert inventory._is_within_root(root / "sub", root) is True
    assert inventory._is_within_root(outside, root) is False
    if os.name == "nt":
        assert inventory._is_within_root(pathlib.Path("Z:/elsewhere"), root) is False


def test_entry_sort_key_and_is_link_like():
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_key_"))
    f = FakeEntry(root / "z.py", isdir_error=OSError("stat failed"))
    assert inventory._entry_sort_key(f) == (False, True, "z.py")
    real_dir = FakeEntry(root / "dir", isdir=True, isfile=False)
    assert inventory._entry_sort_key(real_dir)[:2] == (False, False)
    link = FakeEntry(root / "ln", symlink=True)
    assert inventory._entry_sort_key(link)[0] is True

    # symlink check raising OSError is treated as not a link (unless NT attrs)
    class BadSymlink(FakeEntry):
        def is_symlink(self):
            raise OSError("bad")

    b = BadSymlink(root / "bad", isdir=False, isfile=True)
    if os.name != "nt":
        assert inventory._is_link_like(b) is False
    junc = FakeEntry(root / "j", is_junction=True)
    assert inventory._is_link_like(junc) is True
    jbad = FakeEntry(root / "j2", is_junction=lambda: (_ for _ in ()).throw(OSError("x")))
    if os.name != "nt":
        assert inventory._is_link_like(jbad) is False
    attrs = FakeEntry(root / "rp")
    attrs._attrs = stat.FILE_ATTRIBUTE_REPARSE_POINT if hasattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT") else 0x400
    assert inventory._is_link_like(attrs) is (os.name == "nt")
    plain = FakeEntry(root / "plain")
    plain._attrs = 0
    assert inventory._is_link_like(plain) is False
    statfail = FakeEntry(root / "sf", stat_error=OSError("x"))
    statfail._attrs = None
    assert inventory._is_link_like(statfail) is False


def test_process_regular_file_branches():
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_proc_"))
    f = root / "ok.py"
    f.write_text("x = 1\n", encoding="utf-8")

    st = _state(root)
    entry = FakeEntry(f, isfile=True, size=6)
    inventory._process_entry(entry, st, [])
    assert len(st.included) == 1
    assert st.included[0].relative == "ok.py" and st.languages == {"Python": 1}
    assert st.total_bytes == 6 and st.total_discovered == 1

    # non-regular entry
    st = _state(root)
    inventory._process_entry(FakeEntry(f, isfile=False), st, [])
    assert st.skipped[0].reason == inventory.SkipReason.NOT_REGULAR

    # is_file raises OSError
    st = _state(root)
    inventory._process_entry(FakeEntry(f, isfile_error=OSError("x")), st, [])
    assert st.skipped[0].reason == inventory.SkipReason.PERMISSION_DENIED

    # stat raises OSError
    st = _state(root)
    inventory._process_entry(FakeEntry(f, stat_error=OSError("x")), st, [])
    assert st.skipped[0].reason == inventory.SkipReason.PERMISSION_DENIED

    # file too large for max_file_bytes
    st = _state(root, max_file_bytes=3)
    inventory._process_entry(FakeEntry(f, size=10), st, [])
    assert st.skipped[0].reason == inventory.SkipReason.TOO_LARGE
    assert st.truncated is False

    # cumulative total bytes exceeded
    st = _state(root, max_total_bytes=5)
    inventory._process_entry(FakeEntry(f, size=10), st, [])
    assert st.skipped[0].reason == inventory.SkipReason.TOO_LARGE
    assert st.truncated is True and st.included == []

    # files limit reached short-circuits immediately
    st = _state(root, max_files=0)
    inventory._process_entry(FakeEntry(f), st, [])
    assert st.included == [] and st.truncated is True

    # hidden dot-dir filtering: known skip dirs return silently
    st = _state(root)
    for name in (".git", ".venv", ".pytest_cache"):
        inventory._process_entry(FakeEntry(root / name, name=name, isdir=True, isfile=False,
                                           symlink=False), st, [])
    assert st.included == [] and st.skipped == [] and st.total_discovered == 0

    # dot file skipped silently unless include_hidden allows .env
    st = _state(root)
    inventory._process_entry(FakeEntry(root / ".env", name=".env", isfile=True, size=3), st, [])
    assert st.included == [] and st.skipped == []
    st = _state(root, include_hidden=True)
    env_entry = FakeEntry(root / ".env", name=".env", isfile=True, size=3)
    inventory._process_entry(env_entry, st, [])
    assert st.included and st.included[0].relative == ".env"


def test_periodic_checkpoint_cancels_walk():
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_ckpt_"))
    f = root / "a.py"
    f.write_text("x", encoding="utf-8")

    class Boom(Exception):
        pass

    class Ctx:
        calls = 0

        def checkpoint(self):
            self.calls += 1
            raise Boom()

    ctx = Ctx()
    st = _state(root, context=ctx)
    entry = FakeEntry(f, size=1)
    for _ in range(49):
        inventory._process_entry(entry, st, [])
    assert ctx.calls == 0
    try:
        inventory._process_entry(entry, st, [])
    except Boom:
        pass
    else:
        raise AssertionError("checkpoint exception must propagate")
    assert ctx.calls == 1 and st.truncated is True


def test_symlink_not_followed_is_skipped():
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_link_"))
    target = root / "target.py"
    target.write_text("x", encoding="utf-8")
    entry = FakeEntry(target, name="link.py", symlink=True)
    st = _state(root, follow_symlinks=False)
    inventory._process_entry(entry, st, [])
    assert st.skipped[0].relative == "target.py"
    assert st.skipped[0].reason == inventory.SkipReason.SYMLINK
    assert st.included == []


def test_followed_file_link_deferred_and_deduplicated():
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_flink_"))
    target = root / "real.py"
    target.write_text("x = 1\n", encoding="utf-8")
    entry = FakeEntry(target, symlink=True, size=6)
    st = _state(root, follow_symlinks=True)
    stack = []
    inventory._process_entry(entry, st, stack)
    assert st.deferred and len(st.deferred) == 1
    assert st.included == []
    # process deferred entry: included and target recorded
    inventory._process_entry(st.deferred.popleft(), st, stack, deferred_pass=True)
    assert len(st.included) == 1
    assert st.included[0].path == target.resolve()
    assert st.included[0].relative == "real.py"
    assert os.path.normcase(str(target.resolve())) in st.visited_targets
    # second link resolving to same target is a duplicate
    inventory._process_entry(entry, st, stack)
    assert len(st.deferred) == 0
    assert st.skipped[-1].reason == inventory.SkipReason.DUPLICATE_SYMLINK
    assert len(st.included) == 1


def test_followed_outside_and_broken_links():
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_links2_"))
    outside_dir = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_outside_"))
    outside_file = outside_dir / "x.py"
    outside_file.write_text("x", encoding="utf-8")
    st = _state(root, follow_symlinks=True)
    inventory._process_entry(FakeEntry(outside_file, symlink=True), st, [])
    assert st.skipped[-1].reason == inventory.SkipReason.OUTSIDE_ROOT

    missing = root / "missing.py"
    inventory._process_entry(FakeEntry(missing, symlink=True), st, [])
    assert st.skipped[-1].reason == inventory.SkipReason.BROKEN_SYMLINK


def test_followed_link_resolution_error():
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_linkerr_"))
    target = root / "t.py"
    target.write_text("x", encoding="utf-8")
    st = _state(root, follow_symlinks=True)
    original = pathlib.Path.resolve

    def boom(self, *args, **kwargs):
        raise RuntimeError("loop")

    pathlib.Path.resolve = boom
    try:
        inventory._process_entry(FakeEntry(target, symlink=True), st, [])
    finally:
        pathlib.Path.resolve = original
    assert st.skipped[-1].reason == inventory.SkipReason.PERMISSION_DENIED


def test_followed_directory_link_expands_children(monkeypatch):
    root = pathlib.Path(tempfile.mkdtemp(prefix="cs_inv_dlink_"))
    target_dir = root / "actual"
    target_dir.mkdir()
    (target_dir / "inside.py").write_text("x", encoding="utf-8")
    entry = FakeEntry(target_dir, name="linked", symlink=True, isdir=True, isfile=False)
    st = _state(root, follow_symlinks=True)
    stack = []
    inventory._process_entry(entry, st, stack)
    assert len(st.deferred) == 1
    inventory._process_entry(st.deferred.popleft(), st, stack, deferred_pass=True)
    assert len(stack) == 1 and stack[0].name == "inside.py"
    assert os.path.normcase(str(target_dir.resolve())) in st.visited_targets

    # known skip-dir name on a followed directory link is ignored
    st = _state(root, follow_symlinks=True)
    stack = []
    skip_entry = FakeEntry(target_dir, name="node_modules", symlink=True,
                           isdir=True, isfile=False)
    inventory._process_entry(skip_entry, st, stack)
    inventory._process_entry(st.deferred.popleft(), st, stack, deferred_pass=True)
    assert stack == []

    # scandir failure on followed dir records permission error and truncates
    real_scandir = os.scandir

    def failing(path):
        if pathlib.Path(path) == target_dir:
            raise PermissionError("denied")
        return real_scandir(path)

    monkeypatch.setattr(inventory.os, "scandir", failing)
    st = _state(root, follow_symlinks=True)
    stack = []
    inventory._process_entry(entry, st, stack)
    inventory._process_entry(st.deferred.popleft(), st, stack, deferred_pass=True)
    assert st.skipped[-1].reason == inventory.SkipReason.PERMISSION_DENIED
    assert st.truncated is True and st.errors
