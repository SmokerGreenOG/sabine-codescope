"""
Central file inventory — one walk, one truth.

Phase 1 of deterministic scan: every analyzer receives the same immutable
FileInventory. No module independently rescans the project tree.

v2.3-r5 — Symlink/junction hardening, real-file-first ordering, no resolve()
          per regular file when symlinks are not followed.
Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

import os
import stat as _stat
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# ── Central skip directories (single source of truth) ────────────────

SKIP_DIRS: frozenset[str] = frozenset({
    'node_modules', '__pycache__', '.git', 'build', 'dist', 'venv',
    '.venv', 'target', '.gradle', '.idea', 'vendor', 'bower_components',
    '.tox', '.eggs', 'site-packages', '.pytest_cache', '.mypy_cache',
})

def _source_package(parts, has_init):
    """Admit nested package directories under build, never root build output."""
    start = parts.index("build")
    return start > 0 and all(has_init(parts[:i]) for i in range(start, len(parts) + 1))


def _regular_init(root, parts):
    try:
        info = root.joinpath(*parts, "__init__.py").stat(follow_symlinks=False)
        return _stat.S_ISREG(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & _stat.FILE_ATTRIBUTE_REPARSE_POINT
        )
    except OSError:
        return False


# ── Language detection by extension ──────────────────────────────────

_EXT_LANG: dict[str, str] = {
    '.py': 'Python',
    '.js': 'JavaScript', '.mjs': 'JavaScript', '.cjs': 'JavaScript',
    '.ts': 'TypeScript', '.tsx': 'TypeScript',
    '.java': 'Java', '.kt': 'Kotlin', '.kts': 'Kotlin',
    '.c': 'C', '.cpp': 'C++', '.cc': 'C++', '.cxx': 'C++',
    '.h': 'C/C++ Header', '.hpp': 'C++', '.hxx': 'C++',
    '.go': 'Go', '.rs': 'Rust', '.rb': 'Ruby', '.php': 'PHP',
    '.swift': 'Swift', '.cs': 'C#', '.dart': 'Dart', '.lua': 'Lua',
    '.sh': 'Shell', '.bat': 'Batch',
    '.xml': 'XML', '.html': 'HTML', '.css': 'CSS',
    '.json': 'JSON', '.yaml': 'YAML', '.yml': 'YAML',
    '.toml': 'TOML', '.md': 'Markdown', '.rst': 'reStructuredText',
    '.txt': 'Text', '.sql': 'SQL',
}


# ── Data model ───────────────────────────────────────────────────────


@dataclass(slots=True)
class SourceFile:
    """A source file included in the scan."""
    path: Path               # absolute path (symlink target resolved when followed)
    relative: str            # relative to project root (POSIX separators)
    ext: str                 # lowercase extension, e.g. '.py'
    language: str            # detected language name, or '' if unknown
    size_bytes: int          # file size in bytes
    mtime_ns: int = 0        # modification time captured during inventory


@dataclass(slots=True)
class SkippedFile:
    """A file excluded from the scan with an explicit reason."""
    relative: str            # relative to project root
    reason: str              # skip reason code


# ── Skip reason codes ────────────────────────────────────────────────

class SkipReason:
    """Structured reason codes for skipped files."""
    IGNORED = "ignored"                    # matched skip-dir or dot-prefix
    TOO_LARGE = "too_large"                # exceeds max_file_bytes or max_total_bytes
    SYMLINK = "symlink"                    # symlink/junction with follow_symlinks=False
    PERMISSION_DENIED = "permission_denied" # cannot stat or read
    OUTSIDE_ROOT = "outside_root"          # symlink resolves outside project
    UNSUPPORTED = "unsupported_language"   # extension not recognized
    HIDDEN = "hidden"                      # dot-prefixed file (non-.env)
    DUPLICATE_SYMLINK = "duplicate_symlink" # P0.2: symlink target already visited
    BROKEN_SYMLINK = "broken_symlink"      # link target missing/unreadable
    NOT_REGULAR = "not_regular"            # special file (socket, FIFO, device)


# ── Main collection function ────────────────────────────────────────


def collect_project_files(
    root: Path,
    policy,  # ScanPolicy — duck-typed to avoid circular import
    *,
    include_hidden: bool = False,
    context: 'ScanContext | None' = None,  # P0 R5: cancellation/timeout during walk
) -> 'FileInventory':
    """Walk the project tree once and produce a complete FileInventory.

    All ScanPolicy limits are enforced during collection:
    - max_files: hard stop; marks inventory as truncated
    - max_total_bytes: skips files beyond cumulative limit
    - max_file_bytes: skips individual oversized files
    - follow_symlinks: skips symlinks/junctions when False

    Args:
        root: Resolved absolute path to the project root.
        policy: ScanPolicy instance with limits.
        include_hidden: If True, include dot-prefixed files (e.g. .env).

    Returns:
        FileInventory with included and skipped files.
    """
    root = root.resolve()

    # Duck-typed policy access (avoids circular import with wrapper.py)
    _max_files = getattr(policy, 'max_files', 100_000)
    _max_file_bytes = getattr(policy, 'max_file_bytes', 1_000_000)
    _max_total_bytes = getattr(policy, 'max_total_bytes', 5_000_000_000)
    _follow_symlinks = getattr(policy, 'follow_symlinks', False)

    state = _CollectState(
        root=root,
        max_files=_max_files,
        max_file_bytes=_max_file_bytes,
        max_total_bytes=_max_total_bytes,
        follow_symlinks=_follow_symlinks,
        include_hidden=include_hidden,
        context=context,
    )

    # Opt-in structural indexes can exclude generated analysis artifacts.
    state.generated_dirs = getattr(policy, 'generated_dirs', ())

    # Walk the root directory entries
    try:
        entries = sorted(os.scandir(root), key=_entry_sort_key)
    except PermissionError:
        # P0.8: Report permission error as partial scan (not empty project)
        return FileInventory(
            root=root, included=[], skipped=[],
            total_discovered=0, total_bytes=0, languages={},
            truncated=True,
            errors=[f"Permission denied reading root directory: {root}"],
        )

    # P0.8: Iterative walk — use explicit stack to avoid RecursionError
    # on deeply nested directories. Link-like entries are deferred so real
    # files are always registered first; a link never shadows its target.
    stack: list[os.DirEntry] = list(reversed(entries))
    while not state._files_limit_reached():
        if stack:
            _process_entry(stack.pop(), state, stack)
        elif state.deferred:
            _process_entry(state.deferred.popleft(), state, stack, deferred_pass=True)
        else:
            break

    return FileInventory(
        root=root,
        included=state.included,
        skipped=state.skipped,
        total_discovered=state.total_discovered,
        total_bytes=state.total_bytes,
        languages=dict(sorted(state.languages.items(), key=lambda x: -x[1])),
        truncated=state.truncated,
        errors=state.errors,
    )


# ── Internal state ──────────────────────────────────────────────────


class _CollectState:
    """Mutable state bag for the recursive walk."""
    def __init__(self, root, max_files, max_file_bytes, max_total_bytes,
                 follow_symlinks, include_hidden, context=None):
        self.root = root
        self.max_files = max_files
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.follow_symlinks = follow_symlinks
        self.include_hidden = include_hidden
        self.generated_dirs = ()
        self.context = context  # P0 R5: ScanContext for cancellation/timeout
        self.included: list[SourceFile] = []
        self.skipped: list[SkippedFile] = []
        self.languages: dict[str, int] = {}
        self.total_discovered = 0
        self.total_bytes = 0
        self.truncated = False
        self.errors: list[str] = []  # P0.14: non-fatal errors during walk
        # P0.2: Track resolved targets to detect symlink cycles/duplicates
        self.visited_targets: set[str] = set()
        # Link-like entries processed after the real tree
        self.deferred: deque = deque()
        # P0 R5: Counter for periodic checkpoint
        self._checkpoint_counter = 0

    def _files_limit_reached(self) -> bool:
        if len(self.included) >= self.max_files:
            self.truncated = True
            return True
        return False


# ── Link detection ──────────────────────────────────────────────────

def _is_link_like(entry: os.DirEntry) -> bool:
    """True for symlinks and Windows junctions/reparse-point directories.

    Python versions without DirEntry.is_junction/os.path.isjunction fall back
    to the Windows reparse-point attribute so junctions cannot smuggle the
    walk outside the project root.
    """
    try:
        if entry.is_symlink():
            return True
    except OSError:
        return False
    is_junction = getattr(entry, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                return True
        except OSError:
            pass
    if os.name == "nt":
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            return False
        attrs = getattr(st, "st_file_attributes", 0)
        reparse = getattr(_stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if attrs & reparse:
            return True
    return False


def _entry_sort_key(entry: os.DirEntry):
    """Real directories, then real files, then link-like entries."""
    link = _is_link_like(entry)
    try:
        is_dir = entry.is_dir(follow_symlinks=False)
    except OSError:
        is_dir = False
    return (link, not is_dir, entry.name)


# ── Iterative processor ─────────────────────────────────────────────


def _process_entry(entry: os.DirEntry, state: _CollectState, stack: list,
                   deferred_pass: bool = False) -> None:
    """Process a single filesystem entry: file, directory, or symlink.

    P0.8: Iterative — directories push children onto ``stack`` instead
    of recursing, preventing RecursionError on deeply nested trees.
    """
    if state._files_limit_reached():
        return

    # P0 R5: Periodic checkpoint for cancellation/timeout during inventory walk
    state._checkpoint_counter += 1
    if state.context and state._checkpoint_counter % 50 == 0:
        try:
            state.context.checkpoint()
        except Exception:
            state.truncated = True
            raise

    name = entry.name
    rel = _rel_path(Path(entry.path), state.root)

    # ── Dot-prefix filtering ─────────────────────────────────────
    if name.startswith('.'):
        if name == '.env' and state.include_hidden:
            pass  # allow .env through when explicitly requested
        elif entry.is_dir(follow_symlinks=False) and not _is_link_like(entry):
            if name == '.git' or name in SKIP_DIRS:
                return  # silently skip known tool dirs
            # Allow walking unknown dot-dirs (e.g. .github)
        else:
            return  # skip dot-files (except .env)

    # ── Symlink/junction guard (MUST be checked BEFORE is_dir/is_file) ──
    if _is_link_like(entry):
        if not state.follow_symlinks:
            state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.SYMLINK))
            return
        # When following links: verify target stays within root
        try:
            target = Path(entry.path).resolve()
            if not _is_within_root(target, state.root):
                state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.OUTSIDE_ROOT))
                return
            if not target.exists():
                state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.BROKEN_SYMLINK))
                return
            # P0.2: Detect duplicate/cyclic links by tracking resolved targets
            target_key = os.path.normcase(str(target))
            if target_key in state.visited_targets:
                state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.DUPLICATE_SYMLINK))
                return
        except (OSError, RuntimeError):
            state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.PERMISSION_DENIED))
            return
        if not deferred_pass:
            # Defer: real files register their targets first.
            state.deferred.append(entry)
            return
        # Deferred pass: expand the link target under the link's path.
        if entry.is_dir():
            if name in SKIP_DIRS:
                return
            state.visited_targets.add(target_key)
            try:
                children = sorted(os.scandir(entry.path), key=_entry_sort_key)
            except (PermissionError, OSError):
                state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.PERMISSION_DENIED))
                state.truncated = True
                state.errors.append(f"Permission denied reading directory: {rel}")
                return
            stack.extend(reversed(list(children)))
            return
        # File link: fall through to regular-file handling below (stat follows
        # the link and the resolved target is deduplicated there).
    # (non-link entries continue to the directory/file branches)

    # ── Directories: push children onto stack (iterative) ──────────
    if entry.is_dir(follow_symlinks=False):
        if name in state.generated_dirs or (name in SKIP_DIRS and name != "build"):
            return
        parts = rel.split("/")
        if "build" in parts and not _source_package(
            parts, lambda package: _regular_init(state.root, package)
        ):
            return
        try:
            children = sorted(os.scandir(entry.path), key=_entry_sort_key)
        except (PermissionError, OSError):
            # P0.14: Inaccessible subdirectory → inventory is incomplete.
            # A permission-denied directory means we cannot guarantee
            # the scan saw all files. Mark truncated AND add an error.
            state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.PERMISSION_DENIED))
            state.truncated = True
            state.errors.append(f"Permission denied reading directory: {rel}")
            return
        # Push in reverse so they're processed in sorted order
        stack.extend(reversed(list(children)))
        return

    # ── It's a file ──────────────────────────────────────────────
    if "build" in rel.split("/")[:-1] and not name.endswith(".py"):
        return
    state.total_discovered += 1

    # Ensure it's a regular file (handles broken links, sockets, devices)
    try:
        # Link-like entries only reach here in the deferred pass, where the
        # target was already validated to exist inside the root.
        if not entry.is_file(follow_symlinks=deferred_pass):
            state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.NOT_REGULAR))
            return
    except OSError:
        state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.PERMISSION_DENIED))
        return

    # P0.4 R4 / P0.2: Dedup for links that were followed earlier (deferred
    # entries) — the link path is recorded, its target was validated above.
    try:
        if state.follow_symlinks:
            real = Path(entry.path).resolve()
        else:
            real = Path(entry.path)
    except (OSError, RuntimeError):
        real = Path(entry.path)

    if state.follow_symlinks:
        real_key = os.path.normcase(str(real))
        if real_key in state.visited_targets:
            state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.DUPLICATE_SYMLINK))
            return
        state.visited_targets.add(real_key)

    # Get size and mtime (follow the link target only when symlinks are followed)
    try:
        st = entry.stat(follow_symlinks=state.follow_symlinks)
        sz = st.st_size
        mtime_ns = getattr(st, "st_mtime_ns", 0)
    except (OSError, PermissionError):
        state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.PERMISSION_DENIED))
        return

    # Individual file size limit
    if sz > state.max_file_bytes:
        state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.TOO_LARGE))
        return

    # Cumulative byte limit
    if state.total_bytes + sz > state.max_total_bytes:
        state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.TOO_LARGE))
        state.truncated = True  # P0.6: partial scan due to byte budget
        return

    state.total_bytes += sz

    # Language detection
    ext_lower = _get_ext(name)
    lang = _EXT_LANG.get(ext_lower, '')

    sf = SourceFile(
        path=real,
        relative=rel,
        ext=ext_lower,
        language=lang,
        size_bytes=sz,
        mtime_ns=mtime_ns,
    )
    state.included.append(sf)
    if lang:
        state.languages[lang] = state.languages.get(lang, 0) + 1


def _get_ext(filename: str) -> str:
    """Extract lowercase file extension including the dot."""
    idx = filename.rfind('.')
    return filename[idx:].lower() if idx != -1 else ''


def _rel_path(path: Path, root: Path) -> str:
    """Return relative path with forward slashes."""
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def _is_within_root(target: Path, root: Path) -> bool:
    """Check if resolved link target is within the project root (case-safe)."""
    try:
        target_key = os.path.normcase(os.path.realpath(str(target)))
        root_key = os.path.normcase(os.path.realpath(str(root)))
        return os.path.commonpath([target_key, root_key]) == root_key
    except ValueError:
        return False


# ── Data model ───────────────────────────────────────────────────────


@dataclass(slots=True)
class FileInventory:
    """Complete snapshot of project files after one disciplined walk.

    Every analyzer receives the same included list. No module re-walks.
    """
    root: Path
    included: list[SourceFile]         # files passed to all analyzers
    skipped: list[SkippedFile]         # files excluded with reasons
    total_discovered: int              # total files found before filtering
    total_bytes: int                   # total bytes of included files
    languages: dict[str, int]          # language → file count
    truncated: bool = False            # True when limits capped the result
    errors: list[str] = field(default_factory=list)  # P0.8: non-fatal errors (e.g. permission)


def find_changed_files(inventory: "FileInventory") -> list[dict]:
    """Return tracked files whose size, mtime or presence changed after inventory.

    The check is metadata-based and deliberately cheap: it detects ordinary
    edits, truncation, replacement and deletion during a scan. Files without a
    captured mtime (manually built test inventories) are skipped.
    """
    changed: list[dict] = []
    for sf in inventory.included:
        if not getattr(sf, "mtime_ns", 0):
            continue
        try:
            st = sf.path.stat()
        except OSError as exc:
            changed.append({
                "file": sf.relative,
                "reason": f"removed or unreadable after inventory ({exc})",
            })
            continue
        if st.st_size != sf.size_bytes or st.st_mtime_ns != sf.mtime_ns:
            changed.append({
                "file": sf.relative,
                "reason": "size or modification time changed since inventory",
            })
    return changed
