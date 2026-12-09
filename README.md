# Security Review Lab：用高质量 spec 构建 Python 安全审查 Agent

本仓库是培训用的起始工程。你们将基于 `INTAKE.md` 编写 spec（PRD / Design / Tasks），再按 spec 实现一个审查 Python 项目安全漏洞的 agent，并用评测靶场量化它的质量。

## 目录

| 路径 | 内容 |
|---|---|
| `INTAKE.md` | 项目原始输入：背景、范围、约束、待决问题 |
| `specs/` | 你们的 spec 产出 |
| `agent/` | AgentCore CLI 生成的 agent 工程（Strands）。`app/SecurityAgent/main.py` 目前是示例代码，按 spec 改写 |
| `eval/` | 评测：输出契约、开发集靶场与标注、脚本 |

## 环境准备

- Python 3.12+，[uv](https://docs.astral.sh/uv/)，Node.js（CDK 部署用），AgentCore CLI
- AWS 凭证，且账号已开通 Bedrock 上的 Claude 模型访问
- 复制账号配置并填入你自己的账号 ID：
  ```bash
  cp agent/agentcore/aws-targets.example.json agent/agentcore/aws-targets.json
  ```

## 常用命令

CLI 在 `agent/app/SecurityAgent` 目录下执行（本地直接调 Bedrock，无需部署）：

```bash
cd agent/app/SecurityAgent

# 审查一个目录，产物写入 runs/<run_id>/（report.md / report.json / events.jsonl）
uv run security-agent review ../../../eval/targets/shopapp

# token 预算默认 230000，全量靶场偏紧时调高
uv run security-agent review ../../../eval/targets/shopapp --token-limit 350000

# 切换模型（缺省 global.anthropic.claude-sonnet-5-5，实际 id 逐 run 记录在 report.json）
SECURITY_AGENT_MODEL_ID=global.anthropic.claude-haiku-5-5 uv run security-agent review ../../../eval/targets/shopapp

# 评测闭环：复制靶场 → 跑 N 次 review → 逐次评分 → 汇总 metrics.json
uv run security-agent eval
uv run security-agent eval --consistency 3   # 三次运行，附一致性指标
```

单份报告跑分（仓库根目录执行，纯本地计算，不调模型）：

```bash
python3 eval/scripts/score.py --report agent/app/SecurityAgent/runs/<run_id>/report.json --labels eval/labels/shopapp/labels.json --target eval/targets/shopapp
```

AgentCore 托管方式（与 CLI 共享同一套 prompt / 工具 / 沙箱）：

```bash
cd agent
agentcore dev        # 本地起 HTTP 服务，POST /invocations
agentcore deploy     # 部署到 AgentCore Runtime
```

评测口径与靶场说明见 `eval/README.md`。

## 规则

1. agent 的输出必须符合 `eval/contract/findings.schema.json`。
2. agent 运行时不得读取 `eval/labels/`；文件读取类工具必须限定在传入的目标目录内。
3. 开发集（`eval/targets/shopapp`）可以反复使用；最终成绩以讲师保管的隐藏测试集为准。
