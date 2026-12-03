"""Shared stand-ins and helpers for the acceptance suite (not a test module).

The unit/integration suite restates its model stand-ins per module by
convention; the acceptance suite shares one copy here instead, so each ACC
scenario file stays focused on its construction. The ScriptedModel is the
spike S-1/S-2 pattern from tests/test_agent.py (a custom strands Model
subclass replaying scripted turns) — zero real model calls.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from strands.models import Model

__all__ = [
    "ScriptedModel",
    "Turn",
    "finding_block",
    "make_finding",
    "read_jsonl",
    "run_dirs",
    "write_labels",
]


def make_finding(fid: str = "F-001", **over: Any) -> dict[str, Any]:
    """A finding dict with every required field of findings.schema.json."""
    finding: dict[str, Any] = {
        "id": fid,
        "cwe": "CWE-89",
        "category": "sql-injection",
        "severity": "high",
        "title": f"finding {fid}",
        "sink": {"file": "app.py", "function": "run", "line": 1},
    }
    finding.update(over)
    return finding


def finding_block(obj: Any) -> str:
    """One ```finding fenced block around the JSON-serialised object."""
    return "```finding\n" + json.dumps(obj, ensure_ascii=False) + "\n```"


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def run_dirs(runs: Path) -> list[Path]:
    """Run directories under the runs base dir (empty if it does not exist)."""
    if not runs.exists():
        return []
    return sorted(p for p in runs.iterdir() if p.is_dir())


def write_labels(path: Path, findings: list[dict[str, Any]]) -> Path:
    """A minimal, syntactically valid labels.json for eval scoring."""
    path.write_text(
        json.dumps({"app": "micro", "findings": findings}, ensure_ascii=False),
        encoding="utf-8",
    )
    return path


@dataclass
class Turn:
    """One scripted model response (tests/test_agent.py pattern).

    tool: optional (tool_name, input_dict) — appended as a toolUse block with
    stopReason tool_use so the agent loops into another model call.
    usage: totalTokens reported for this call.
    """

    text: str
    tool: Optional[tuple[str, dict[str, Any]]] = None
    usage: int = 0


class ScriptedModel(Model):
    """Scripted stand-in replaying one Turn per call, with usage metadata.

    ``seen_messages`` snapshots the message list handed to each call so tests
    can assert exactly what the "model" ever got to see (e.g. only the uniform
    denial text, never labels content).
    """

    def __init__(self, turns):
        self.turns = list(turns)
        self.calls = 0
        self.seen_messages = []  # per-call messages snapshot, for leak asserts

    def get_config(self):
        return {"model_id": "fake-model"}

    def update_config(self, **kw):
        pass

    async def structured_output(self, output_model, prompt, system_prompt=None, **kw):
        raise NotImplementedError

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kw):
        assert self.calls < len(self.turns), "model called more times than scripted"
        turn = self.turns[self.calls]
        self.calls += 1
        self.seen_messages.append(json.loads(json.dumps(messages, default=str)))
        yield {"messageStart": {"role": "assistant"}}
        yield {"contentBlockStart": {"start": {}}}
        yield {"contentBlockDelta": {"delta": {"text": turn.text}}}
        yield {"contentBlockStop": {}}
        if turn.tool is not None:
            name, tool_input = turn.tool
            yield {
                "contentBlockStart": {
                    "start": {"toolUse": {"toolUseId": f"t{self.calls}", "name": name}}
                }
            }
            yield {
                "contentBlockDelta": {
                    "delta": {"toolUse": {"input": json.dumps(tool_input)}}
                }
            }
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"messageStop": {"stopReason": "end_turn"}}
        half = turn.usage // 2
        yield {
            "metadata": {
                "usage": {
                    "inputTokens": half,
                    "outputTokens": turn.usage - half,
                    "totalTokens": turn.usage,
                },
                "metrics": {"latencyMs": 1},
            }
        }
