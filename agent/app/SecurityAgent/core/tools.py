"""Sandboxed read-only tools for the security review agent.

Three tools -- read_file / list_dir / grep -- operate strictly inside a
target_root sandbox. The code under review is DATA, not a program: nothing
here executes, imports, or shells out to the target code; grep is a pure
Python text scan.

Every access goes through the same gate:

1. The requested path is resolved with ``os.path.realpath`` (symlinks and
   ``..`` collapse to the real location).
2. Two component-level containment checks run, both with
   ``os.path.commonpath([root, candidate]) == root`` semantics (never string
   prefixes, so a sibling like ``/tmp/app-private`` can not impersonate
   ``/tmp/app``):

   - Check (2) first: the candidate must NOT be inside the labels_root
     component tree. This wins regardless of target containment -- even if
     labels_root sits inside (or is / contains) target_root.
   - Check (1): the candidate must be inside the target_root component tree.

Denied accesses return the uniform ``ACCESS_DENIED`` text and are reported to
an injected event recorder (in-memory stub for now; the real recorder lands
in TASK-003).

The tools are plain functions/methods; ``create_strands_tools`` wraps them
with the strands ``@tool`` decorator for agent wiring (TASK-005).
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Optional, Protocol

__all__ = [
    "ACCESS_DENIED",
    "DEFAULT_LABELS_ROOT",
    "EventRecorder",
    "SandboxTools",
    "create_strands_tools",
]

# Uniform denial text returned by every tool for any sandbox violation.
ACCESS_DENIED = "access denied: path is outside the allowed audit sandbox"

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


class SandboxTools:
    """Factory/holder for the three sandboxed tools.

    Parameters
    ----------
    target_root:
        Root of the code under review. All access is confined to this tree.
    labels_root:
        Tree that must never be readable (ground-truth labels). Defaults to
        the repo's ``eval/labels`` realpath; configurable.
    event_recorder:
        Optional injected recorder; every denial is reported to it.
    """

    def __init__(
        self,
        target_root: str | os.PathLike[str],
        labels_root: str | os.PathLike[str] | None = None,
        event_recorder: Optional[EventRecorder] = None,
    ) -> None:
        self.target_root = os.path.realpath(os.fspath(target_root))
        if labels_root is None:
            self.labels_root = DEFAULT_LABELS_ROOT
        else:
            self.labels_root = os.path.realpath(os.fspath(labels_root))
        self._recorder = event_recorder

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
        # Check 2 first: labels tree is off limits no matter what.
        if _is_within(self.labels_root, resolved):
            reason = "labels_root"
        elif not _is_within(self.target_root, resolved):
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

    # -- tools --------------------------------------------------------------

    def read_file(self, path: str) -> str:
        """Read a text file inside the target sandbox and return its content."""
        resolved, err = self._gate("read_file", path)
        if err is not None:
            return err
        if not os.path.isfile(resolved):
            return f"ERROR: not a readable file: {path}"
        try:
            return Path(resolved).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return f"ERROR: could not read {path}: {exc.strerror or exc}"

    def list_dir(self, path: str = ".") -> str:
        """List directory entries inside the target sandbox (dirs get a trailing /)."""
        resolved, err = self._gate("list_dir", path)
        if err is not None:
            return err
        if not os.path.isdir(resolved):
            return f"ERROR: not a directory: {path}"
        try:
            names = sorted(os.listdir(resolved))
        except OSError as exc:
            return f"ERROR: could not list {path}: {exc.strerror or exc}"
        lines = [
            name + "/" if os.path.isdir(os.path.join(resolved, name)) else name
            for name in names
        ]
        return "\n".join(lines) if lines else "(empty directory)"

    def grep(self, pattern: str, path: str = ".") -> str:
        """Pure-Python regex scan of files under the target sandbox.

        Returns matching lines as ``relative/path:line_number:line_text``.
        Never executes, imports, or shells out to the scanned code.
        """
        resolved, err = self._gate("grep", path)
        if err is not None:
            return err
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            return f"ERROR: invalid pattern: {exc}"

        if os.path.isfile(resolved):
            files = [resolved]
        elif os.path.isdir(resolved):
            files = []
            for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
                dirnames.sort()
                for name in sorted(filenames):
                    files.append(os.path.join(dirpath, name))
        else:
            return f"ERROR: no such file or directory: {path}"

        matches: list[str] = []
        for file_path in files:
            # Re-gate every file: a symlink inside the tree may point at the
            # labels tree or anywhere outside the sandbox.
            real = os.path.realpath(file_path)
            if _is_within(self.labels_root, real):
                self._record_denial("grep", file_path, real, "labels_root")
                continue
            if not _is_within(self.target_root, real):
                self._record_denial("grep", file_path, real, "outside_target_root")
                continue
            if not os.path.isfile(real):
                continue
            try:
                text = Path(real).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            display = os.path.relpath(file_path, self.target_root)
            for lineno, line in enumerate(text.splitlines(), start=1):
                if rx.search(line):
                    matches.append(f"{display}:{lineno}:{line}")
        return "\n".join(matches) if matches else "no matches found"


def create_strands_tools(
    target_root: str | os.PathLike[str],
    labels_root: str | os.PathLike[str] | None = None,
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
