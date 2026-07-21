"""
Central file inventory — one walk, one truth.

Phase 1 of deterministic scan: every analyzer receives the same immutable
FileInventory. No module independently rescans the project tree.

Signed: SmokerGreenOG | Sabine Core Tools Suite
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# ── Central skip directories (single source of truth) ────────────────

SKIP_DIRS: frozenset[str] = frozenset({
    'node_modules', '__pycache__', '.git', 'build', 'dist', 'venv',
    '.venv', 'target', '.gradle', '.idea', 'vendor', 'bower_components',
    '.tox', '.eggs', 'site-packages', '.pytest_cache', '.mypy_cache',
})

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
    path: Path               # absolute resolved path
    relative: str            # relative to project root (POSIX separators)
    ext: str                 # lowercase extension, e.g. '.py'
    language: str            # detected language name, or '' if unknown
    size_bytes: int          # file size in bytes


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
    SYMLINK = "symlink"                    # symlink with follow_symlinks=False
    PERMISSION_DENIED = "permission_denied" # cannot stat or read
    OUTSIDE_ROOT = "outside_root"          # symlink resolves outside project
    UNSUPPORTED = "unsupported_language"   # extension not recognized
    HIDDEN = "hidden"                      # dot-prefixed file (non-.env)
    DUPLICATE_SYMLINK = "duplicate_symlink" # P0.2: symlink target already visited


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
    - follow_symlinks: skips symlinks when False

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

    # Walk the root directory entries
    try:
        entries = sorted(os.scandir(root), key=lambda e: (not e.is_dir(), e.is_symlink(), e.name))
    except PermissionError:
        # P0.8: Report permission error as partial scan (not empty project)
        return FileInventory(
            root=root, included=[], skipped=[],
            total_discovered=0, total_bytes=0, languages={},
            truncated=True,
            errors=[f"Permission denied reading root directory: {root}"],
        )

    # P0.8: Iterative walk — use explicit stack to avoid RecursionError
    # on deeply nested directories.
    stack: list[os.DirEntry] = list(reversed(entries))
    while stack and not state._files_limit_reached():
        entry = stack.pop()
        _process_entry(entry, state, stack)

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
        # P0 R5: Counter for periodic checkpoint
        self._checkpoint_counter = 0

    def _files_limit_reached(self) -> bool:
        if len(self.included) >= self.max_files:
            self.truncated = True
            return True
        return False


# ── Iterative processor ─────────────────────────────────────────────


def _process_entry(entry: os.DirEntry, state: _CollectState, stack: list) -> None:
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
        elif entry.is_dir():
            if name in SKIP_DIRS or name.startswith('.git'):
                return  # silently skip known tool dirs
            # Allow walking unknown dot-dirs (e.g. .github)
        else:
            return  # skip dot-files (except .env)

    # ── Symlink guard (MUST be checked BEFORE is_dir/is_file) ─────
    if entry.is_symlink():
        if not state.follow_symlinks:
            state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.SYMLINK))
            return
        # When following symlinks: verify target stays within root
        try:
            target = Path(entry.path).resolve()
            if not _is_within_root(target, state.root):
                state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.OUTSIDE_ROOT))
                return
            # P0.2: Detect duplicate/cyclic symlinks by tracking resolved targets
            target_key = str(target)
            if target_key in state.visited_targets:
                state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.DUPLICATE_SYMLINK))
                return
            state.visited_targets.add(target_key)
        except (OSError, RuntimeError):
            state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.PERMISSION_DENIED))
            return

    # ── Directories: push children onto stack (iterative) ──────────
    if entry.is_dir():
        if name in SKIP_DIRS:
            return
        try:
            children = sorted(os.scandir(entry.path),
                            key=lambda e: (not e.is_dir(), e.is_symlink(), e.name))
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
    state.total_discovered += 1

    # Symlink check
    if not state.follow_symlinks and entry.is_symlink():
        state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.SYMLINK))
        return

    # Ensure it's a regular file (handles broken symlinks etc.)
    try:
        if not entry.is_file():
            return
    except OSError:
        state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.PERMISSION_DENIED))
        return

    # P0.4 R4: Realpath dedup for ALL files (not just symlink targets)
    # Resolve to real path and skip if already visited via another route.
    try:
        real = Path(entry.path).resolve()
        real_key = str(real)
        if real_key in state.visited_targets:
            state.skipped.append(SkippedFile(relative=rel, reason=SkipReason.DUPLICATE_SYMLINK))
            return
        state.visited_targets.add(real_key)
    except (OSError, RuntimeError):
        pass  # can't resolve — proceed anyway

    # Get size
    try:
        sz = entry.stat().st_size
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
        path=Path(entry.path).resolve(),
        relative=rel,
        ext=ext_lower,
        language=lang,
        size_bytes=sz,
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
    """Check if resolved symlink target is within the project root."""
    try:
        target.relative_to(root)
        return True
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
