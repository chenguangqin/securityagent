"""Sandboxed read-only tools for the security review agent.

Three tools -- read_file / list_dir / grep -- operate strictly inside a
target_root sandbox. The code under review is DATA, not a program: nothing
here executes, imports, or shells out to the target code; grep is a pure
Python text scan.

Every access goes through the same gate:

1. The requested path is resolved with ``os.path.realpath`` (symlinks and
   ``..`` collapse to the real location).
2. Two containment checks run on **filesystem identity** (S01 fix): the
   resolved candidate and each of its ancestor directories are compared to
   the root with ``os.path.samestat`` -- never string prefixes and never
   string path comparison, so neither a sibling like ``/tmp/app-private``
   nor a case alias like ``LABELS`` (on a case-insensitive filesystem) can
   impersonate / bypass the root. A root that does not exist contains
   nothing (the check simply never hits).

   - Check (2) first: the candidate must NOT be inside any labels root.
     This wins regardless of target containment -- even if a labels root
     sits inside (or is / contains) target_root.
   - Check (1): the candidate must be inside the target_root tree.
3. Hardlink laundering (S03 fix): on construction the ``(st_dev, st_ino)``
   of every regular file under the labels roots is collected; read_file and
   grep stat each file before opening and refuse files whose identity is in
   that set (reason ``labels_hardlink``), so a hardlink of a labels file
   planted inside the target cannot be read.

Resource limits (S10/S11 fix): read_file refuses files over
``MAX_READ_BYTES``; grep refuses patterns over ``MAX_GREP_PATTERN_CHARS``,
scans files line by line (never whole-file reads), truncates lines over
``MAX_GREP_LINE_CHARS`` for matching, and caps output at
``MAX_GREP_MATCHES`` matches.

Denied accesses return the uniform ``ACCESS_DENIED`` text and are reported to
an injected event recorder. Every non-denied call (success or plain error)
is reported as one ``tool_call`` event with a result-size summary (COR-06);
denials are reported as ``access_denied`` only, never both.

The tools are plain functions/methods; ``create_strands_tools`` wraps them
with the strands ``@tool`` decorator for agent wiring (TASK-005).
"""

from __future__ import annotations

import os
import re
import stat as stat_module
from pathlib import Path
from typing import Any, Iterable, Optional, Protocol

__all__ = [
    "ACCESS_DENIED",
    "DEFAULT_LABELS_ROOT",
    "EventRecorder",
    "MAX_GREP_LINE_CHARS",
    "MAX_GREP_MATCHES",
    "MAX_GREP_PATTERN_CHARS",
    "MAX_READ_BYTES",
    "SandboxTools",
    "create_strands_tools",
]

# Uniform denial text returned by every tool for any sandbox violation.
ACCESS_DENIED = "access denied: path is outside the allowed audit sandbox"

#: Resource limits (S10/S11): refuse oversized reads, patterns and outputs.
MAX_READ_BYTES = 2_000_000
MAX_GREP_PATTERN_CHARS = 512
MAX_GREP_LINE_CHARS = 10_000
MAX_GREP_MATCHES = 500

# Repo layout: <repo>/agent/app/SecurityAgent/core/tools.py -> <repo>/eval/labels
_REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_LABELS_ROOT = os.path.realpath(str(_REPO_ROOT / "eval" / "labels"))


class EventRecorder(Protocol):
    """Injected event sink. Real implementation arrives in TASK-003."""

    def record(self, event: dict[str, Any]) -> None: ...


def _is_within(root: str, candidate: str) -> bool:
    """Component-level containment: candidate is root or lives under root.

    Uses os.path.commonpath semantics, not string prefixes, so
    ``/tmp/app-private`` is NOT within ``/tmp/app``.
    """
    try:
        return os.path.commonpath([root, candidate]) == root
    except ValueError:
        # Mixed absolute/relative or different drives: treat as not contained.
        return False


def _is_within_fs(root: str, candidate: str) -> bool:
    """Filesystem-identity containment (S01 fix).

    True when ``candidate`` itself or any of its ancestor directories is the
    same filesystem object as ``root``, per ``os.path.samestat``. Unlike a
    string comparison of realpaths this is immune to case aliases on
    case-insensitive filesystems (``LABELS`` vs ``labels``). A ``root`` that
    does not exist contains nothing (the check never hits); a nonexistent
    component of ``candidate`` is skipped and the walk continues upward.
    """
    try:
        root_stat = os.stat(root)
    except OSError:
        return False
    path = candidate
    while True:
        try:
            if os.path.samestat(os.stat(path), root_stat):
                return True
        except OSError:
            pass  # nonexistent / unreadable component: keep walking up
        parent = os.path.dirname(path)
        if parent == path:
            return False
        path = parent


class SandboxTools:
    """Factory/holder for the three sandboxed tools.

    Parameters
    ----------
    target_root:
        Root of the code under review. All access is confined to this tree.
    labels_root:
        Tree(s) that must never be readable (ground-truth labels): a single
        path or an iterable of paths. Defaults to the repo's ``eval/labels``
        realpath; configurable.
    event_recorder:
        Optional injected recorder; every denial is reported to it, and every
        non-denied call is reported as a ``tool_call`` summary (COR-06).
    """

    def __init__(
        self,
        target_root: str | os.PathLike[str],
        labels_root: (
            str | os.PathLike[str] | Iterable[str | os.PathLike[str]] | None
        ) = None,
        event_recorder: Optional[EventRecorder] = None,
    ) -> None:
        self.target_root = os.path.realpath(os.fspath(target_root))
        if labels_root is None:
            roots: tuple[str, ...] = (DEFAULT_LABELS_ROOT,)
        elif isinstance(labels_root, (str, os.PathLike)):
            roots = (os.path.realpath(os.fspath(labels_root)),)
        else:
            roots = tuple(os.path.realpath(os.fspath(r)) for r in labels_root)
        self.labels_roots = roots
        self.labels_root = roots[0]  # backward-compatible single-root view
        # S03: identity set of every regular file under the labels roots, so
        # a hardlink of a labels file planted inside the target is refused.
        self._labels_file_ids = self._collect_labels_file_ids(roots)
        self._recorder = event_recorder

    @staticmethod
    def _collect_labels_file_ids(
        roots: Iterable[str],
    ) -> frozenset[tuple[int, int]]:
        """(st_dev, st_ino) of every regular file under the labels roots.

        A nonexistent root contributes nothing; a root that is itself a
        regular file contributes its own identity.
        """
        ids: set[tuple[int, int]] = set()

        def _add(path: str) -> None:
            try:
                st = os.lstat(path)
            except OSError:
                return
            if stat_module.S_ISREG(st.st_mode):
                ids.add((st.st_dev, st.st_ino))

        for root in roots:
            if os.path.isdir(root):
                for dirpath, _dirnames, filenames in os.walk(
                    root, followlinks=False
                ):
                    for name in filenames:
                        _add(os.path.join(dirpath, name))
            else:
                _add(root)
        return frozenset(ids)

    def _is_labels_hardlink(self, resolved: str) -> bool:
        """True when the resolved file shares an inode with a labels file."""
        if not self._labels_file_ids:
            return False
        try:
            st = os.stat(resolved)
        except OSError:
            return False
        return (st.st_dev, st.st_ino) in self._labels_file_ids

    # -- sandbox gate -------------------------------------------------------

    def _resolve(self, path: str | os.PathLike[str]) -> str:
        raw = os.fspath(path)
        if not os.path.isabs(raw):
            raw = os.path.join(self.target_root, raw)
        return os.path.realpath(raw)

    def _gate(
        self, tool: str, requested: str | os.PathLike[str]
    ) -> tuple[Optional[str], Optional[str]]:
        """Resolve and validate a path.

        Returns (resolved_path, None) when allowed, (None, ACCESS_DENIED)
        when denied (after recording the denial event).
        """
        resolved = self._resolve(requested)
        # Check 2 first: labels trees are off limits no matter what. Both
        # checks are filesystem-identity based (S01), not string compares.
        if any(_is_within_fs(root, resolved) for root in self.labels_roots):
            reason = "labels_root"
        elif not _is_within_fs(self.target_root, resolved):
            reason = "outside_target_root"
        else:
            return resolved, None
        self._record_denial(tool, requested, resolved, reason)
        return None, ACCESS_DENIED

    def _record_denial(
        self,
        tool: str,
        requested: str | os.PathLike[str],
        resolved: str,
        reason: str,
    ) -> None:
        if self._recorder is None:
            return
        self._recorder.record(
            {
                "event": "access_denied",
                "tool": tool,
                "requested_path": os.fspath(requested),
                "resolved_path": resolved,
                "reason": reason,
            }
        )

    def _record_call(
        self,
        tool: str,
        requested: str | os.PathLike[str],
        result: str,
        pattern: Optional[str] = None,
    ) -> str:
        """Report one non-denied call (COR-06) and pass the result through."""
        if self._recorder is not None:
            event: dict[str, Any] = {
                "event": "tool_call",
                "tool": tool,
                "requested_path": os.fspath(requested),
                "result_size": len(result),
            }
            if pattern is not None:
                event["pattern"] = pattern[:120]
            self._recorder.record(event)
        return result

    # -- tools --------------------------------------------------------------

    def read_file(self, path: str) -> str:
        """Read a text file inside the target sandbox and return its content."""
        resolved, err = self._gate("read_file", path)
        if err is not None:
            return err
        if self._is_labels_hardlink(resolved):
            self._record_denial("read_file", path, resolved, "labels_hardlink")
            return ACCESS_DENIED
        if not os.path.isfile(resolved):
            return self._record_call(
                "read_file", path, f"ERROR: not a readable file: {path}"
            )
        try:
            size = os.stat(resolved).st_size
            if size > MAX_READ_BYTES:
                return self._record_call(
                    "read_file",
                    path,
                    f"ERROR: file too large ({size} bytes > "
                    f"{MAX_READ_BYTES} byte limit): {path}",
                )
            result = Path(resolved).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            result = f"ERROR: could not read {path}: {exc.strerror or exc}"
        return self._record_call("read_file", path, result)

    def list_dir(self, path: str = ".") -> str:
        """List directory entries inside the target sandbox (dirs get a trailing /)."""
        resolved, err = self._gate("list_dir", path)
        if err is not None:
            return err
        if not os.path.isdir(resolved):
            return self._record_call("list_dir", path, f"ERROR: not a directory: {path}")
        try:
            names = sorted(os.listdir(resolved))
        except OSError as exc:
            return self._record_call(
                "list_dir", path, f"ERROR: could not list {path}: {exc.strerror or exc}"
            )
        lines = [
            name + "/" if os.path.isdir(os.path.join(resolved, name)) else name
            for name in names
        ]
        result = "\n".join(lines) if lines else "(empty directory)"
        return self._record_call("list_dir", path, result)

    def grep(self, pattern: str, path: str = ".") -> str:
        """Pure-Python regex scan of files under the target sandbox.

        Returns matching lines as ``relative/path:line_number:line_text``.
        Never executes, imports, or shells out to the scanned code. Files are
        scanned line by line (streaming, S10); lines over
        ``MAX_GREP_LINE_CHARS`` are truncated for matching; patterns over
        ``MAX_GREP_PATTERN_CHARS`` are refused; output is capped at
        ``MAX_GREP_MATCHES`` matches (S11).
        """
        resolved, err = self._gate("grep", path)
        if err is not None:
            return err
        if len(pattern) > MAX_GREP_PATTERN_CHARS:
            return self._record_call(
                "grep",
                path,
                f"ERROR: pattern too long ({len(pattern)} > "
                f"{MAX_GREP_PATTERN_CHARS} chars)",
                pattern=pattern,
            )
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            return self._record_call(
                "grep", path, f"ERROR: invalid pattern: {exc}", pattern=pattern
            )

        if os.path.isfile(resolved):
            files = [resolved]
        elif os.path.isdir(resolved):
            files = []
            for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
                dirnames.sort()
                for name in sorted(filenames):
                    files.append(os.path.join(dirpath, name))
        else:
            return self._record_call(
                "grep",
                path,
                f"ERROR: no such file or directory: {path}",
                pattern=pattern,
            )

        matches: list[str] = []
        truncated = False
        for file_path in files:
            # Re-gate every file: a symlink inside the tree may point at the
            # labels tree or anywhere outside the sandbox.
            real = os.path.realpath(file_path)
            if any(_is_within_fs(root, real) for root in self.labels_roots):
                self._record_denial("grep", file_path, real, "labels_root")
                continue
            if not _is_within_fs(self.target_root, real):
                self._record_denial("grep", file_path, real, "outside_target_root")
                continue
            if self._is_labels_hardlink(real):
                self._record_denial("grep", file_path, real, "labels_hardlink")
                continue
            if not os.path.isfile(real):
                continue
            display = os.path.relpath(file_path, self.target_root)
            try:
                with open(real, "r", encoding="utf-8", errors="replace") as fh:
                    for lineno, line in enumerate(fh, start=1):
                        line = line.rstrip("\n").rstrip("\r")
                        if len(line) > MAX_GREP_LINE_CHARS:
                            line = line[:MAX_GREP_LINE_CHARS]
                        if rx.search(line):
                            matches.append(f"{display}:{lineno}:{line}")
                            if len(matches) >= MAX_GREP_MATCHES:
                                truncated = True
                                break
            except OSError:
                continue
            if truncated:
                break
        if not matches:
            result = "no matches found"
        else:
            lines_out = list(matches)
            if truncated:
                lines_out.append(
                    f"... (output truncated at {MAX_GREP_MATCHES} matches)"
                )
            result = "\n".join(lines_out)
        return self._record_call("grep", path, result, pattern=pattern)


def create_strands_tools(
    target_root: str | os.PathLike[str],
    labels_root: (
        str | os.PathLike[str] | Iterable[str | os.PathLike[str]] | None
    ) = None,
    event_recorder: Optional[EventRecorder] = None,
) -> list:
    """Wrap the sandboxed tools with the strands ``@tool`` decorator.

    Requires strands-agents; agent wiring happens in TASK-005.
    """
    from strands import tool

    sandbox = SandboxTools(
        target_root=target_root,
        labels_root=labels_root,
        event_recorder=event_recorder,
    )

    @tool
    def read_file(path: str) -> str:
        """Read a text file inside the code-under-review sandbox.

        Args:
            path: File path, absolute or relative to the target root.
        """
        return sandbox.read_file(path)

    @tool
    def list_dir(path: str = ".") -> str:
        """List directory entries inside the code-under-review sandbox.

        Args:
            path: Directory path, absolute or relative to the target root.
        """
        return sandbox.list_dir(path)

    @tool
    def grep(pattern: str, path: str = ".") -> str:
        """Search file contents under the sandbox with a Python regex.

        Args:
            pattern: Python regular expression matched against each line.
            path: File or directory to scan, relative to the target root.
        """
        return sandbox.grep(pattern, path)

    return [read_file, list_dir, grep]
