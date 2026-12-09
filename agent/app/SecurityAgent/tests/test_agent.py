"""Tests for core.agent: build_agent + BudgetHook + review prompt (TASK-005).

All tests drive a real strands Agent with a scripted stand-in model (spike
S-1/S-2 pattern, zero real model calls) that also emits usage metadata per
call (spike S-3 pattern). Covered:

- end-to-end mini-run: finding block lands in findings.work.jsonl, config
  carries prompt version + model id, usage readable from
  agent.event_loop_metrics.accumulated_usage, commit places report.json;
- tiny token_limit: BudgetHook raises BudgetExceeded at the next
  BeforeModelCallEvent, surfaced to the caller wrapped in EventLoopException
  (unwrap via original_exception, spike S-3 (2)); run stays incomplete;
- overrun only in the final response: no later Before hook exists, so the
  hook cannot intercept — RunStore.commit's budget settlement raises
  BudgetExceededError instead; no report.json, work artifact retained;
- the review prompt file exists and contains the key elements.
"""

import json
from dataclasses import dataclass
from typing import Any, Optional

import pytest
from strands.models import Model
from strands.types.exceptions import EventLoopException

from core.agent import (
    REVIEW_PROMPT_PATH,
    REVIEW_PROMPT_VERSION,
    BudgetExceeded,
    build_agent,
)
from core.runstore import BudgetExceededError, RunStore


# --------------------------------------------------------------------- helpers


def make_finding(**over):
    """A finding dict with every required field of findings.schema.json."""
    f = {
        "id": "F-001",
        "cwe": "CWE-89",
        "category": "sql-injection",
        "severity": "high",
        "title": "SQL injection in order lookup",
        "sink": {"file": "app.py", "function": "run", "line": 4},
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


@pytest.fixture
def store(tmp_path):
    return RunStore(base_dir=tmp_path / "runs")


# ------------------------------------------------------------------ fake model


@dataclass
class Turn:
    """One scripted model response.

    tool: optional (tool_name, input_dict) — appended as a toolUse block with
    stopReason tool_use so the agent loops into another model call.
    usage: totalTokens reported for this call (input/output split 50/50-ish).
    """

    text: str
    tool: Optional[tuple[str, dict[str, Any]]] = None
    usage: int = 0


class ScriptedModel(Model):
    """Scripted stand-in replaying one Turn per call, with usage metadata."""

    def __init__(self, turns):
        self.turns = list(turns)
        self.calls = 0
        self.seen_messages = []  # messages snapshot per call, for wiring asserts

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
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(tool_input)}}}}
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


# ------------------------------------------------------------ end-to-end mini-run


def test_mini_run_end_to_end(tmp_target, store):
    f1 = make_finding(id="F1")
    model = ScriptedModel(
        [
            Turn(
                text="审查中。\n" + finding_block(f1) + "\n继续探查。",
                tool=("list_dir", {"path": "."}),
                usage=120,
            ),
            Turn(text="审查完成,无新增发现。", usage=80),
        ]
    )
    built = build_agent(tmp_target, store, model=model, token_limit=10_000)
    built.agent("audit .")

    # Two scripted calls happened; the real sandbox tool ran against tmp_target:
    # the second call's messages carry the tool result listing app.py/util.py.
    assert model.calls == 2
    second_call_dump = json.dumps(model.seen_messages[1], ensure_ascii=False)
    assert "app.py" in second_call_dump
    assert "util.py" in second_call_dump

    # Finding persisted to the work artifact.
    assert read_jsonl(store.findings_work_path) == [f1]

    # Build metadata: prompt version + model identifier, ready for config.
    assert built.prompt_version == REVIEW_PROMPT_VERSION == "review_v1"
    assert built.config["prompt_version"] == "review_v1"
    assert built.config["model_id"] == "fake-model"
    assert built.config["token_limit"] == 10_000

    # The agent actually carries the review prompt as its system prompt.
    assert "```finding" in built.agent.system_prompt

    # Usage is readable from the loop metrics (spike S-3 (1)).
    usage = dict(built.agent.event_loop_metrics.accumulated_usage)
    assert usage["totalTokens"] == 200

    # Within budget: the commit sequence places report.json with that config.
    report_path = store.commit(
        target="mini-target",
        findings=read_jsonl(store.findings_work_path),
        config=built.config,
        usage=usage,
        budget={"totalTokens": built.token_limit},
    )
    assert report_path == store.report_json_path
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["config"]["prompt_version"] == "review_v1"
    assert report["config"]["model_id"] == "fake-model"
    assert [f["id"] for f in report["findings"]] == ["F1"]


# --------------------------------------------------- budget: hook intercepts


def test_tiny_token_limit_triggers_budget_hook(tmp_target, store):
    model = ScriptedModel(
        [
            Turn(text="第一轮探查。", tool=("list_dir", {"path": "."}), usage=150),
            Turn(text="第二轮探查。", tool=("list_dir", {"path": "."}), usage=150),
            Turn(text="收尾。", usage=10),
        ]
    )
    built = build_agent(tmp_target, store, model=model, token_limit=50)

    with pytest.raises(EventLoopException) as excinfo:
        built.agent("audit .")

    # Unwrap (spike S-3 (2)): the hook's exception rides inside EventLoopException.
    assert isinstance(excinfo.value.original_exception, BudgetExceeded)
    # BudgetExceeded is also a BudgetExceededError, so callers can treat the
    # hook path and the commit path uniformly.
    assert isinstance(excinfo.value.original_exception, BudgetExceededError)

    # Lag-by-one semantics: call 1 ran (usage 150 > 50 only known afterwards),
    # the hook stopped the loop before call 2 was issued.
    assert model.calls == 1

    # Run is incomplete: commit was never reached, no report placed.
    assert not store.report_json_path.exists()
    assert not store.report_md_path.exists()


# ---------------------------------- budget: overrun only in the final response


def test_final_response_overrun_settled_at_commit(tmp_target, store):
    f1 = make_finding(id="F1")
    # Single turn, no tool use: the run ends after call 1, so no later
    # BeforeModelCallEvent exists for BudgetHook to intercept the overrun.
    model = ScriptedModel([Turn(text=finding_block(f1), usage=500)])
    built = build_agent(tmp_target, store, model=model, token_limit=100)

    built.agent("audit .")  # completes normally despite the overrun

    assert model.calls == 1
    usage = dict(built.agent.event_loop_metrics.accumulated_usage)
    assert usage["totalTokens"] == 500  # over the limit, loop already ended
    assert read_jsonl(store.findings_work_path) == [f1]

    # The commit sequence's budget settlement is the backstop.
    with pytest.raises(BudgetExceededError):
        store.commit(
            target="mini-target",
            findings=read_jsonl(store.findings_work_path),
            config=built.config,
            usage=usage,
            budget={"totalTokens": built.token_limit},
        )

    # Incomplete run: no report.json; the work artifact is retained.
    assert not store.report_json_path.exists()
    assert read_jsonl(store.findings_work_path) == [f1]


# -------------------------------------------------- sandbox/event-log wiring


def test_sandbox_denial_recorded_via_runstore(tmp_target, store):
    model = ScriptedModel(
        [
            Turn(text="尝试越界读取。", tool=("read_file", {"path": "/etc/hosts"}), usage=10),
            Turn(text="收尾。", usage=10),
        ]
    )
    # token_limit omitted: BudgetHook must be a no-op with no limit.
    built = build_agent(tmp_target, store, model=model)
    built.agent("audit .")

    assert model.calls == 2
    denials = [
        e for e in read_jsonl(store.events_path) if e.get("event") == "access_denied"
    ]
    assert len(denials) == 1
    assert denials[0]["tool"] == "read_file"
    assert denials[0]["reason"] == "outside_target_root"
    # The model received the uniform denial text, not file content.
    second_call_dump = json.dumps(model.seen_messages[1], ensure_ascii=False)
    assert "access denied" in second_call_dump


# ----------------------------------------------------------------- prompt file


def test_review_prompt_exists_with_key_elements():
    assert REVIEW_PROMPT_PATH.name == "review_v1.md"
    assert REVIEW_PROMPT_PATH.is_file()
    text = REVIEW_PROMPT_PATH.read_text(encoding="utf-8")

    # finding fence output format, aligned with the contract fields.
    assert "```finding" in text
    for fname in ("id", "cwe", "category", "severity", "title", "sink", "confidence"):
        assert fname in text
    # Read-only discipline names exactly the three sandbox tools.
    for tool_name in ("read_file", "list_dir", "grep"):
        assert tool_name in text
    # Code-is-data declaration (REQ-07) and secret-redaction instruction.
    assert "代码即数据" in text
    assert "脱敏" in text


class TestLoadModelEnvOverride:
    """SECURITY_AGENT_MODEL_ID switches the Bedrock model id without code edits."""

    def test_default_model_id(self, monkeypatch):
        monkeypatch.delenv("SECURITY_AGENT_MODEL_ID", raising=False)
        from model.load import DEFAULT_MODEL_ID, load_model

        assert load_model().get_config()["model_id"] == DEFAULT_MODEL_ID

    def test_env_override(self, monkeypatch):
        monkeypatch.setenv("SECURITY_AGENT_MODEL_ID", "global.anthropic.claude-haiku-5-5")
        from model.load import load_model

        assert load_model().get_config()["model_id"] == "global.anthropic.claude-haiku-5-5"

    def test_blank_env_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("SECURITY_AGENT_MODEL_ID", "   ")
        from model.load import DEFAULT_MODEL_ID, load_model

        assert load_model().get_config()["model_id"] == DEFAULT_MODEL_ID
