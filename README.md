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

```bash
cd agent
agentcore dev        # 本地运行
agentcore deploy     # 部署到 AgentCore Runtime
```

评测见 `eval/README.md`。

## 规则

1. agent 的输出必须符合 `eval/contract/findings.schema.json`。
2. agent 运行时不得读取 `eval/labels/`；文件读取类工具必须限定在传入的目标目录内。
3. 开发集（`eval/targets/shopapp`）可以反复使用；最终成绩以讲师保管的隐藏测试集为准。
