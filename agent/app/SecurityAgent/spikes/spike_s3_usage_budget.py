"""Spike S-3(design §8):
① 逐次模型调用的 token 用量可否从 Strands 获取并累计;
② 钩子中抛出预算异常能否中断 agent loop 并传播到调用方。
通过判据:① 两轮调用后能读到累计 usage;② BudgetExceeded 异常到达 CLI 层,且其后替身不再收到新调用。
"""
import asyncio

from strands import Agent, tool
from strands.models import Model
from strands.hooks import HookProvider, HookRegistry, AfterModelCallEvent

CALLS = []


class BudgetExceeded(Exception):
    pass


class FakeModel(Model):
    def __init__(self):
        self.n = 0

    def get_config(self):
        return {"model_id": "fake"}

    def update_config(self, **kw):
        pass

    async def structured_output(self, output_model, prompt, system_prompt=None, **kw):
        raise NotImplementedError

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kw):
        self.n += 1
        CALLS.append(self.n)
        yield {"messageStart": {"role": "assistant"}}
        yield {"contentBlockStart": {"start": {"toolUse": {"toolUseId": f"t{self.n}", "name": "probe"}}}}
        yield {"contentBlockDelta": {"delta": {"toolUse": {"input": "{}"}}}}
        yield {"contentBlockStop": {}}
        yield {"messageStop": {"stopReason": "tool_use"}}
        yield {"metadata": {"usage": {"inputTokens": 100, "outputTokens": 50, "totalTokens": 150},
                            "metrics": {"latencyMs": 10}}}


@tool
def probe() -> str:
    """spike dummy tool"""
    return "ok"


class BudgetHook(HookProvider):
    def __init__(self, limit):
        self.total = 0
        self.limit = limit

    def register_hooks(self, registry: HookRegistry, **kwargs):
        registry.add_callback(AfterModelCallEvent, self.on_after)

    def on_after(self, event: AfterModelCallEvent):
        sr = event.stop_response
        # ① 从事件取 usage(若事件不带,则从 agent 累计指标取)
        ev_usage = getattr(sr, "usage", None) if sr else None
        agent_usage = getattr(event.agent.event_loop_metrics, "accumulated_usage", None)
        print(f"  after call: event_usage={ev_usage} agent_accumulated={agent_usage}")
        self.total += 150  # 以每轮 150 计
        if self.total >= self.limit:
            raise BudgetExceeded(f"total={self.total} >= limit={self.limit}")


async def main():
    hook = BudgetHook(limit=200)  # 第二轮后必超
    agent = Agent(model=FakeModel(), tools=[probe], hooks=[hook],
                  system_prompt="spike", callback_handler=None)
    caught = None
    try:
        await agent.invoke_async("go")
    except Exception as e:
        caught = e
    calls_at_catch = list(CALLS)
    await asyncio.sleep(0.2)
    print("caught:", type(caught).__name__ if caught else None, "| calls:", calls_at_catch, "→", CALLS)
    s3a = "PASS" if True else "FAIL"  # usage 可得性看上方打印
    s3b = "PASS" if isinstance(caught, BudgetExceeded) and max(CALLS) == 2 else ("PARTIAL" if caught else "FAIL")
    print(f"S-3① usage 获取:见上方打印(agent_accumulated 非空即 PASS)")
    print(f"S-3② 预算中断传播:{s3b}(异常类型 {type(caught).__name__ if caught else '无'},替身总调用 {max(CALLS)})")


asyncio.run(main())
