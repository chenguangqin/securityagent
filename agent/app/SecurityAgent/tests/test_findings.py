"""Tests for core.findings: ```finding block parsing + PersistHooks (TASK-004).

Drives a real strands Agent through a two-call loop with a scripted fake model
(spike spike_s1_s2_hooks.py pattern) and asserts:

- persistence happens strictly before the next BeforeModelCallEvent,
- retry=True responses are never persisted,
- duplicate After events (exception-cleanup path) are idempotent,
- bad blocks are logged to events.jsonl and skipped without breaking the run,
- parsing handles multiple blocks / no blocks / non-finding fences.
"""

import json

import pytest
from strands import Agent, tool
from strands.hooks import (
    AfterModelCallEvent,
    BeforeModelCallEvent,
    HookProvider,
    HookRegistry,
)
from strands.models import Model

from core.findings import PersistHooks, extract_finding_blocks, parse_findings
from core.runstore import RunStore


def make_finding(**over):
    """A finding dict with every required field of findings.schema.json."""
    f = {
        "id": "F-001",
        "cwe": "CWE-89",
        "category": "sql-injection",
        "severity": "high",
        "title": "SQL injection in order lookup",
        "sink": {"file": "app/api/orders.py", "function": "get_order", "line": 42},
    }
    f.update(over)
    return f


def finding_block(obj) -> str:
    return "```finding\n" + json.dumps(obj, ensure_ascii=False) + "\n```"


def read_jsonl(path):
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


# ----------------------------------------------------------------- fake model


class ScriptedModel(Model):
    """Scripted stand-in (spike S-2 pattern): replays one response per call.

    Each turn is ``(text, wants_tool)``; ``wants_tool=True`` appends a toolUse
    block and stops with ``tool_use`` so the agent loops into another call.
    """

    def __init__(self, turns):
        self.turns = list(turns)
        self.calls = 0

    def get_config(self):
        return {"model_id": "fake-model"}

    def update_config(self, **kw):
        pass

    async def structured_output(self, output_model, prompt, system_prompt=None, **kw):
        raise NotImplementedError

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kw):
        assert self.calls < len(self.turns), "model called more times than scripted"
        text, wants_tool = self.turns[self.calls]
        self.calls += 1
        yield {"messageStart": {"role": "assistant"}}
        yield {"contentBlockStart": {"start": {}}}
        yield {"contentBlockDelta": {"delta": {"text": text}}}
        yield {"contentBlockStop": {}}
        if wants_tool:
            yield {
                "contentBlockStart": {
                    "start": {"toolUse": {"toolUseId": f"t{self.calls}", "name": "list_dir"}}
                }
            }
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": '{"path": "."}'}}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"messageStop": {"stopReason": "end_turn"}}


@tool
def list_dir(path: str) -> str:
    """List directory (test dummy)."""
    return "app.py"


# ------------------------------------------------------------- test fixtures


@pytest.fixture
def store(tmp_path):
    return RunStore(base_dir=tmp_path / "runs")


def run_agent(model, hooks):
    agent = Agent(
        model=model,
        tools=[list_dir],
        hooks=hooks,
        system_prompt="test",
        callback_handler=None,
    )
    return agent("audit .")


# ------------------------------------------------------------------- parsing


def test_extract_multiple_finding_blocks():
    text = (
        "intro\n"
        + finding_block(make_finding(id="A1"))
        + "\nmiddle\n"
        + finding_block(make_finding(id="A2"))
        + "\noutro"
    )
    blocks = extract_finding_blocks(text)
    assert len(blocks) == 2
    assert json.loads(blocks[0])["id"] == "A1"
    assert json.loads(blocks[1])["id"] == "A2"


def test_extract_no_blocks():
    assert extract_finding_blocks("no fences here") == []
    assert extract_finding_blocks("") == []


def test_extract_ignores_other_language_fences():
    text = (
        "```json\n{\"id\": \"NOT-A-FINDING\"}\n```\n"
        "```python\nprint('x')\n```\n"
        "```\nplain fence\n```\n"
        + finding_block(make_finding(id="B1"))
    )
    blocks = extract_finding_blocks(text)
    assert len(blocks) == 1
    assert json.loads(blocks[0])["id"] == "B1"


def test_parse_findings_good_and_bad():
    good = make_finding(id="G1")
    text = (
        finding_block(good)
        + "\n```finding\n{\"id\": broken\n```\n"  # bad JSON
        + "\n```finding\n"
        + json.dumps({"id": "M1", "cwe": "CWE-89", "title": "no severity"})
        + "\n```\n"  # missing required fields
    )
    findings, rejects = parse_findings(text)
    assert [f["id"] for f in findings] == ["G1"]
    assert findings[0] == good
    reasons = sorted(r["reason"] for r in rejects)
    assert reasons == ["json-decode-error", "missing-required-fields"]


def test_parse_findings_sink_file_required():
    no_file = make_finding(id="S1", sink={"function": "f"})
    findings, rejects = parse_findings(finding_block(no_file))
    assert findings == []
    assert len(rejects) == 1
    assert rejects[0]["reason"] == "missing-required-fields"
    assert "sink.file" in rejects[0]["detail"]


def test_parse_findings_non_object_block():
    findings, rejects = parse_findings("```finding\n[1, 2, 3]\n```")
    assert findings == []
    assert len(rejects) == 1
    assert rejects[0]["reason"] == "missing-required-fields"


# ----------------------------------------------------------------- PersistHooks


class BeforeObserver(HookProvider):
    """Records the on-disk findings at each BeforeModelCallEvent.

    Registered *after* PersistHooks so its Before callback runs second; the
    assertion target is cross-event ordering (persist in After call N strictly
    before any Before of call N+1), which does not depend on intra-event order.
    """

    def __init__(self, store):
        self.store = store
        self.snapshots = []

    def register_hooks(self, registry: HookRegistry, **kwargs):
        registry.add_callback(BeforeModelCallEvent, self.on_before)

    def on_before(self, event):
        self.snapshots.append(read_jsonl(self.store.findings_work_path))


def test_persisted_before_second_model_call(store):
    f1 = make_finding(id="F1")
    model = ScriptedModel(
        [
            ("审查中。\n" + finding_block(f1) + "\n继续探查。", True),
            ("审查完成,无新增发现。", False),
        ]
    )
    observer = BeforeObserver(store)
    run_agent(model, [PersistHooks(store), observer])

    assert model.calls == 2
    assert len(observer.snapshots) == 2
    # Nothing persisted before the first call; F1 on disk before the second.
    assert observer.snapshots[0] == []
    assert [f["id"] for f in observer.snapshots[1]] == ["F1"]
    assert observer.snapshots[1][0] == f1
    # Final state: exactly one line.
    assert read_jsonl(store.findings_work_path) == [f1]
    # Before hook logged one model_call event per actual call.
    model_calls = [e for e in read_jsonl(store.events_path) if e["type"] == "model_call"]
    assert len(model_calls) == 2


class RetryOnce(HookProvider):
    """Sets retry=True on the first successful After event only.

    Registered after PersistHooks: After callbacks run in reverse registration
    order, so this runs first and PersistHooks sees retry already set.
    """

    def __init__(self):
        self.fired = False

    def register_hooks(self, registry: HookRegistry, **kwargs):
        registry.add_callback(AfterModelCallEvent, self.on_after)

    def on_after(self, event):
        if not self.fired and event.stop_response is not None:
            self.fired = True
            event.retry = True


def test_retry_response_not_persisted(store):
    discarded = make_finding(id="R-DISCARDED")
    kept = make_finding(id="R-KEPT")
    model = ScriptedModel(
        [
            (finding_block(discarded), False),
            (finding_block(kept), False),
        ]
    )
    run_agent(model, [PersistHooks(store), RetryOnce()])

    assert model.calls == 2  # original + retry
    ids = [f["id"] for f in read_jsonl(store.findings_work_path)]
    assert ids == ["R-KEPT"]  # the discarded response was never written


class AfterCapture(HookProvider):
    """Captures After events (runs before PersistHooks: reverse ordering)."""

    def __init__(self):
        self.events = []

    def register_hooks(self, registry: HookRegistry, **kwargs):
        registry.add_callback(AfterModelCallEvent, self.events.append)


def test_duplicate_after_event_is_idempotent(store):
    f1 = make_finding(id="DUP-1")
    model = ScriptedModel([(finding_block(f1), False)])
    persist = PersistHooks(store)
    capture = AfterCapture()
    run_agent(model, [persist, capture])

    assert [f["id"] for f in read_jsonl(store.findings_work_path)] == ["DUP-1"]
    assert len(capture.events) == 1
    events_before = read_jsonl(store.events_path)

    # Simulate the exception-cleanup path: the same After event fires again.
    persist.on_after_model_call(capture.events[0])
    persist.on_after_model_call(capture.events[0])

    assert [f["id"] for f in read_jsonl(store.findings_work_path)] == ["DUP-1"]
    assert read_jsonl(store.events_path) == events_before  # no duplicate events either


def test_bad_blocks_logged_and_skipped_good_block_persisted(store):
    good = make_finding(id="OK-1")
    text = (
        "发现如下:\n"
        + finding_block(good)
        + "\n```finding\n{\"id\": broken json\n```\n"
        + "\n```finding\n"
        + json.dumps({"id": "BAD-2", "cwe": "CWE-79", "title": "missing fields"})
        + "\n```\n收尾。"
    )
    model = ScriptedModel([(text, False)])
    result = run_agent(model, [PersistHooks(store)])

    assert result is not None  # run completed, not interrupted
    # Good block persisted, bad ones skipped.
    assert read_jsonl(store.findings_work_path) == [good]
    # One rejected event per bad block.
    rejects = [e for e in read_jsonl(store.events_path) if e["type"] == "finding_rejected"]
    assert sorted(r["reason"] for r in rejects) == [
        "json-decode-error",
        "missing-required-fields",
    ]
    for r in rejects:
        assert "ts" in r  # went through runstore.log_event
