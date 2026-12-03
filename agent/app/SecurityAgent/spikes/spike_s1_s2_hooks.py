"""Spike S-1/S-2(design §8):
S-1 Strands 钩子时序:AfterModelCallEvent 中的持久化是否严格先于下一次 BeforeModelCallEvent。
S-2 模型可替身:自定义 Model(脚本化两轮响应:第一轮带 finding 块+工具调用,第二轮收尾)能否驱动 Agent。
通过判据:事件序列为 before(1) → after(1) → persist(1) → before(2) → after(2),且替身收到两次调用。
"""
import asyncio, json, tempfile, pathlib

from strands import Agent, tool
from strands.models import Model
from strands.hooks import HookProvider, HookRegistry, BeforeModelCallEvent, AfterModelCallEvent

EVENTS = []
WORK = pathlib.Path(tempfile.mkdtemp()) / "findings.work.jsonl"

TURN1_TEXT = '审查中。\n```finding\n{"id":"F1","cwe":"CWE-89","category":"sql-injection","severity":"high","title":"demo","sink":{"file":"app.py"}}\n```\n继续探查。'


class FakeModel(Model):
    """S-2:脚本化替身。第一轮:文本(含 finding 块)+ toolUse;第二轮:纯文本收尾。"""

    def __init__(self):
        self.calls = 0

    def get_config(self):
        return {"model_id": "fake-model"}

    def update_config(self, **kw):
        pass

    async def structured_output(self, output_model, prompt, system_prompt=None, **kw):
        raise NotImplementedError

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kw):
        self.calls += 1
        n = self.calls
        EVENTS.append(("model_received_call", n))
        yield {"messageStart": {"role": "assistant"}}
        if n == 1:
            yield {"contentBlockStart": {"start": {}}}
            yield {"contentBlockDelta": {"delta": {"text": TURN1_TEXT}}}
            yield {"contentBlockStop": {}}
            yield {"contentBlockStart": {"start": {"toolUse": {"toolUseId": "t1", "name": "list_dir"}}}}
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": '{"path":"."}'}}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"contentBlockStart": {"start": {}}}
            yield {"contentBlockDelta": {"delta": {"text": "审查完成,无新增发现。"}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "end_turn"}}


@tool
def list_dir(path: str) -> str:
    """List directory (spike dummy)."""
    EVENTS.append(("tool_called", path))
    return "app.py"


class PersistHooks(HookProvider):
    def register_hooks(self, registry: HookRegistry, **kwargs):
        registry.add_callback(BeforeModelCallEvent, self.on_before)
        registry.add_callback(AfterModelCallEvent, self.on_after)

    def on_before(self, event: BeforeModelCallEvent):
        EVENTS.append(("before_model_call", WORK.exists() and WORK.read_text().count("\n")))

    def on_after(self, event: AfterModelCallEvent):
        # 解析本轮响应文本中的 finding 块并持久化(模拟 findings.py)
        sr = event.stop_response
        msg = (getattr(sr, "message", None) or {}) if sr else {}
        text = "".join(b.get("text", "") for b in (msg.get("content") or []) if isinstance(b, dict))
        found = "```finding" in text
        if found:
            with open(WORK, "a") as f:
                f.write(json.dumps({"from_call_text_len": len(text)}) + "\n")
                f.flush()
        EVENTS.append(("after_model_call_persisted", found))


async def main():
    agent = Agent(model=FakeModel(), tools=[list_dir], hooks=[PersistHooks()],
                  system_prompt="spike", callback_handler=None)
    result = await agent.invoke_async("audit .")
    print("RESULT:", str(result)[:60].replace("\n", " "))
    print("EVENTS:")
    for e in EVENTS:
        print("  ", e)
    # 判据
    seq = [e[0] for e in EVENTS]
    i_after1 = seq.index("after_model_call_persisted")
    i_before2 = seq.index("before_model_call", i_after1)
    second_call_rows = [e for e in EVENTS if e[0] == "model_received_call" and e[1] == 2]
    work_lines_at_before2 = EVENTS[i_before2][1]
    ok = bool(second_call_rows) and work_lines_at_before2 == 1
    print("S-1 PASS" if ok else "S-1 FAIL", "| 第二次 before_model_call 时工作产物行数 =", work_lines_at_before2)
    print("S-2 PASS" if len(second_call_rows) == 1 else "S-2 FAIL", "| 替身收到调用次数 =", max(e[1] for e in EVENTS if e[0] == "model_received_call"))


asyncio.run(main())
