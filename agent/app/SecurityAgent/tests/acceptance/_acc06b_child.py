"""ACC-06b 子进程驱动脚本(非测试文件,pytest 不收集)。

在真实子进程内跑一次完整 review:进程内调 ``core.cli.main(argv,
model_factory=...)``(与 ``uv run security-agent review`` 同一入口函数;
子进程方式本身无法注入替身)。替身模型的每次 ``stream()`` 都向父测试
起的本地 HTTP 服务(仅 127.0.0.1 临时端口)取下一条脚本化响应——父测试
借此精确感知"第二次模型调用请求已发起",随后对本进程 SIGKILL。
第二次请求服务端挂起不答,本进程即停在模型调用中等死。
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request

from strands.models import Model

from core.cli import main


class HttpScriptedModel(Model):
    """每次模型调用都向父测试的 turn 服务取一条脚本化响应并重放。"""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    def get_config(self):
        return {"model_id": "http-scripted-model"}

    def update_config(self, **kw):
        pass

    async def structured_output(self, output_model, prompt, system_prompt=None, **kw):
        raise NotImplementedError

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kw):
        # 阻塞式取回下一 turn:第二次调用时服务端挂起不答,本进程停在
        # 这里直到父测试 SIGKILL。
        with urllib.request.urlopen(self.base_url + "/call", timeout=600) as resp:
            turn = json.loads(resp.read().decode("utf-8"))
        yield {"messageStart": {"role": "assistant"}}
        yield {"contentBlockStart": {"start": {}}}
        yield {"contentBlockDelta": {"delta": {"text": turn["text"]}}}
        yield {"contentBlockStop": {}}
        if turn.get("tool"):
            name, tool_input = turn["tool"]
            yield {
                "contentBlockStart": {
                    "start": {"toolUse": {"toolUseId": "t1", "name": name}}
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
        usage = int(turn.get("usage", 0))
        half = usage // 2
        yield {
            "metadata": {
                "usage": {
                    "inputTokens": half,
                    "outputTokens": usage - half,
                    "totalTokens": usage,
                },
                "metrics": {"latencyMs": 1},
            }
        }


def _main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True, help="turn 服务地址(127.0.0.1)")
    parser.add_argument("--target", required=True)
    parser.add_argument("--runs-dir", required=True)
    args = parser.parse_args()
    return main(
        ["review", args.target, "--runs-dir", args.runs_dir],
        model_factory=lambda: HttpScriptedModel(args.url),
    )


if __name__ == "__main__":
    sys.exit(_main())
