"""Finding block parsing and persistence hooks (TASK-004).

Model responses may embed findings as fenced blocks whose language marker is
``finding``::

    ```finding
    {"id": "F1", "cwe": "CWE-89", ...}
    ```

This module extracts those blocks, validates the required fields of the
external contract (``eval/contract/findings.schema.json``: a finding requires
``id/cwe/category/severity/title/sink`` with ``sink.file``), and persists each
valid finding via :meth:`RunStore.append_finding` inside
``AfterModelCallEvent`` — append+flush+fsync happens in the hook, so a finding
is on disk strictly before the next ``BeforeModelCallEvent`` fires.

Bad blocks (JSON parse failure or missing required fields) are logged to
``events.jsonl`` and skipped; they never interrupt the run.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any

from strands.hooks import (
    AfterModelCallEvent,
    BeforeModelCallEvent,
    HookProvider,
    HookRegistry,
)

from .runstore import RunStore

#: Required fields of the ``finding`` object in findings.schema.json.
FINDING_REQUIRED_FIELDS: tuple[str, ...] = (
    "id",
    "cwe",
    "category",
    "severity",
    "title",
    "sink",
)

# Standard markdown fence with the exact language marker ``finding`` (optional
# surrounding spaces); the JSON body sits on the following lines. Non-greedy up
# to the closing fence.
_FENCE_RE = re.compile(r"```[ \t]*finding[ \t]*\r?\n(.*?)```", re.DOTALL)


# ------------------------------------------------------------------- parsing


def extract_finding_blocks(text: str) -> list[str]:
    """Raw bodies of ```finding fenced blocks, in order of appearance.

    Fences with any other (or no) language marker are ignored.
    """
    return [m.group(1).strip() for m in _FENCE_RE.finditer(text)]


def _sink_path_problems(file_value: Any) -> list[str]:
    """Path-semantics problems of ``sink.file`` (COR-04).

    The contract defines ``sink.file`` as relative to the target root: an
    absolute path, or one that still escapes the root after ``normpath``
    (leading ``..``), is a bad block.
    """
    path = str(file_value)
    if os.path.isabs(path):
        return [f"invalid sink.file path (absolute): {path}"]
    normalized = os.path.normpath(path)
    if normalized == os.pardir or normalized.startswith(os.pardir + os.sep):
        return [f"invalid sink.file path (escapes target root): {path}"]
    return []


def validate_finding(obj: Any) -> list[str]:
    """Problems with a parsed block; empty list means the block is acceptable.

    Checks presence of the contract's required fields plus the path semantics
    of ``sink.file`` (COR-04); full schema validation happens at commit time
    in :meth:`RunStore.commit`.
    """
    if not isinstance(obj, dict):
        return ["finding block is not a JSON object"]
    problems = [f"missing required field: {k}" for k in FINDING_REQUIRED_FIELDS if k not in obj]
    sink = obj.get("sink")
    if "sink" in obj and (not isinstance(sink, dict) or "file" not in sink):
        problems.append("sink.file is required")
    elif isinstance(sink, dict) and "file" in sink:
        problems.extend(_sink_path_problems(sink["file"]))
    return problems


def parse_findings(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse every ```finding block in ``text``.

    Returns ``(findings, rejects)``: valid finding dicts in order, plus one
    reject record per bad block with ``reason`` (``json-decode-error`` |
    ``missing-required-fields`` | ``invalid-sink-path``), ``detail`` and the
    raw ``block`` text. Never raises on bad input.

    Reason codes are kebab-case on purpose: these records flow into
    ``RunStore.log_event``, whose high-entropy redaction can mangle long
    snake_case tokens (>= 20 chars of ``[A-Za-z0-9+=_]``), while hyphens split
    tokens into short, untouched segments.
    """
    findings: list[dict[str, Any]] = []
    rejects: list[dict[str, Any]] = []
    for block in extract_finding_blocks(text):
        try:
            obj = json.loads(block)
        except json.JSONDecodeError as exc:
            rejects.append(
                {"reason": "json-decode-error", "detail": str(exc), "block": block}
            )
            continue
        problems = validate_finding(obj)
        if problems:
            if all(p.startswith("invalid sink.file path") for p in problems):
                reason = "invalid-sink-path"
            else:
                reason = "missing-required-fields"
            rejects.append(
                {
                    "reason": reason,
                    "detail": "; ".join(problems),
                    "block": block,
                }
            )
            continue
        findings.append(obj)
    return findings, rejects


# --------------------------------------------------------------------- hooks


def _message_text(message: Any) -> str:
    """Concatenated text of a converse-style assistant message."""
    content = (message or {}).get("content") or []
    return "".join(b.get("text", "") for b in content if isinstance(b, dict))


class PersistHooks(HookProvider):
    """Strands hooks that persist ```finding blocks per model call (TASK-004).

    - ``AfterModelCallEvent``: skips ``retry=True`` (the response is discarded
      and the model re-invoked) and failed calls (``stop_response is None``);
      otherwise parses the response text, appends each valid finding via
      :meth:`RunStore.append_finding` (flush+fsync inside, i.e. persisted
      strictly before the next ``BeforeModelCallEvent``) and logs one
      ``finding_rejected`` event per bad block.

      Idempotent: the exception-cleanup path can fire more After events than
      actual model calls, so each response is processed at most once, keyed by
      ``(model call index, sha256 of response text)``.

    - ``BeforeModelCallEvent``: increments the call index, logs a
      ``model_call`` event, and checks work-artifact consistency (findings
      persisted so far == lines on disk), logging an
      ``artifact_mismatch`` event on divergence.
    """

    def __init__(self, runstore: RunStore) -> None:
        self.runstore = runstore
        self._call_index = 0  # increments on every BeforeModelCallEvent
        self._persisted_count = 0
        self._processed: set[tuple[int, str]] = set()

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeModelCallEvent, self.on_before_model_call)
        registry.add_callback(AfterModelCallEvent, self.on_after_model_call)

    # -- BeforeModelCallEvent --------------------------------------------------

    def on_before_model_call(self, event: BeforeModelCallEvent) -> None:
        self._call_index += 1
        on_disk = self._findings_on_disk()
        self.runstore.log_event(
            {
                "type": "model_call",
                "call_index": self._call_index,
                "findings_on_disk": on_disk,
            }
        )
        if on_disk != self._persisted_count:
            self.runstore.log_event(
                {
                    "type": "artifact_mismatch",
                    "call_index": self._call_index,
                    "persisted": self._persisted_count,
                    "on_disk": on_disk,
                }
            )

    def _findings_on_disk(self) -> int:
        path = self.runstore.findings_work_path
        if not path.exists():
            return 0
        return sum(
            1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
        )

    # -- AfterModelCallEvent ---------------------------------------------------

    def on_after_model_call(self, event: AfterModelCallEvent) -> None:
        if event.retry:
            return  # response will be discarded and the model called again
        if event.stop_response is None:
            return  # failed model call: nothing to parse
        text = _message_text(event.stop_response.message)
        key = (self._call_index, hashlib.sha256(text.encode("utf-8")).hexdigest())
        if key in self._processed:
            return  # duplicate After event (cleanup path): already handled
        self._processed.add(key)

        findings, rejects = parse_findings(text)
        for reject in rejects:
            self.runstore.log_event(
                {"type": "finding_rejected", "call_index": self._call_index, **reject}
            )
        for finding in findings:
            self.runstore.append_finding(finding)
            self._persisted_count += 1
