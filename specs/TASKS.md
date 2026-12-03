# Tasks: security agent 第一期(baseline + 评测闭环)

- 版本:v3(2026-12-03,t-r1/t-r2 修订,见 tasks.revisions.md)· tier: standard · 依据:design.md v3(待重批 plan-design;plan-design/1 为 v2 批准)、prd.md v7
- 执行约定:每张 ticket 一个独立本地 commit(lab 仓无远端,退化为同序 commit 序列);单独 context 执行;规模上限 ~400 行改动,超出即回来拆;本期全部为双向门改动(可 revert),无单向门。
- 工作目录:lab 仓 `/Users/qcguang/Desktop/projects/securityagent`;代码在 `agent/app/SecurityAgent/`(下称 APP),评分器在 `eval/scripts/`。DoD 均在 APP 目录运行(score 测试经相对路径引用 eval/)。

### TASK-001 prefactor:清残留与工程准备
- 需求：—(A-08 清障)
- 设计：design §2(组件表)、intake A-08
- 依赖：无
- 执行角色：worker
- 风险：autopilot
- 规模：S
- 内容：删除 `APP/mcp_client/` 与 `APP/skills/` 内示例残留;`pyproject.toml` 增 dev 依赖组(pytest、jsonschema);建 `APP/core/` 包骨架(空模块:agent/tools/findings/runstore/cli/evalrunner + prompts/ 目录)与 `APP/tests/` 骨架(conftest 含临时目录 fixture);`[project.scripts]` 注册 `security-agent = core.cli:main` 占位。main.py 本张不动(TASK-009)。
- 验收：工程可安装、测试基座可运行
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv sync && uv run python -c "import core" && uv run pytest -q`

### TASK-002 沙箱工具层
- 需求：REQ-02、INV-1、INV-2、INV-4
- 设计：design §2 工具层、§5 沙箱
- 依赖：TASK-001
- 执行角色：worker
- 风险：autopilot
- 规模：M
- 内容：`core/tools.py`:read_file / list_dir / grep 三件(grep 为纯 Python 文本扫描,无 exec/import 路径);每次访问 realpath 后做组件级双检查(labels 拒绝优先,`os.path.commonpath` 语义);拒绝返回统一错误文本并回调事件记录器(接口注入,TASK-003 前用内存桩)。ticket 内先写测试:同名兄弟目录(`/tmp/app` vs `/tmp/app-private`)、labels 三构造(显式路径/labels 为目标根/目标内 symlink 指向 labels)、目标内指向外部的 symlink、正常读写例。
- 验收：ACC-03、ACC-04(单测版)
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run pytest tests/test_tools.py -q`

### TASK-003 runstore:run 目录、工作产物、脱敏、提交序列
- 需求：REQ-04、REQ-06、REQ-13、REQ-14、INV-3、NFR-02、NFR-03
- 设计：design §2 Run 管理、§4、§5 脱敏
- 依赖：TASK-001
- 执行角色：worker
- 风险：autopilot
- 规模：M
- 内容：`core/runstore.py`:run_id(UTC 时间戳-pid-随机4位)+ 独占目录创建(冲突重试);`findings.work.jsonl` append+flush+fsync 接口;`events.jsonl`(工具调用/模型调用/持久化/拒绝事件,行内容过脱敏);脱敏过滤器(递归遍历报告对象全部字符串字段 + markdown + 日志行;AKIA/ASIA、PEM、password/secret/token 赋值、≥20 位高熵串 → 前 4 位 + `…[redacted]`);提交序列:组装→预算结算(超限则不提交)→脱敏→jsonschema 校验(eval/contract/findings.schema.json)→report.md 落位→`os.rename` 原子落位 report.json。先写测试:目录独占与不覆盖(ACC-07 的 run 保全部分)、提交序列中途异常后无 report.json、**末次响应超限**(组装后预算结算发现累计超限→不落位 report.json、工作产物保留、按未完成结束——design §8 带走项)、脱敏覆盖报告级字段(ACC-12 单测版,含 target 路径含伪 AKIA)、校验不过不落位(INV-3)。
- 验收：ACC-06(序列部分)、ACC-12(单测版)
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run pytest tests/test_runstore.py -q`

### TASK-004 findings 解析与持久化钩子
- 需求：REQ-03、REQ-06③
- 设计：design §2 解析与持久化;spike S-1 约束(retry 跳过、幂等)
- 依赖：TASK-003
- 执行角色：worker
- 风险：autopilot
- 规模：M
- 内容：`core/findings.py`:```finding``` 围栏块解析(JSON 必填字段校验,坏块记事件并忽略);`PersistHooks`(AfterModelCallEvent:`stop_response.message` 取文本→解析→经 runstore append+fsync;retry=True 跳过;按本轮已处理块幂等;BeforeModelCallEvent:断言工作产物一致性/记录事件)。先写测试:复用 spike 的 FakeModel 模式驱动两轮 loop,断言持久化先于第二次调用、retry 不重复写、坏 JSON 块忽略且记事件。
- 验收：ACC-06b(进程内时序版;真 SIGKILL 在 TASK-010)
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run pytest tests/test_findings.py -q`

### TASK-005 agent 构造与审查 prompt
- 需求：REQ-02、REQ-07、REQ-12(共核部分)、REQ-04、NFR-01
- 设计：design §2 Agent 构造/审查 prompt;spike S-3 约束(usage 滞后一轮、EventLoopException 解包)
- 依赖：TASK-002、TASK-004
- 执行角色：worker
- 风险：autopilot
- 规模：M
- 内容：`core/agent.py` `build_agent(target_root, run_store, model=None, token_limit=None)`:默认 `model/load.py`,可注入替身;注册沙箱工具、PersistHooks、BudgetHook(accumulated_usage 滞后一轮检查,超限抛 BudgetExceeded);`core/prompts/review_v1.md`(prompt 版本标识入 config):角色、只读纪律、finding 块输出格式(契约字段)、代码即数据(REQ-07)、密钥脱敏指令。先写测试:替身模型端到端 mini-run(发现落工作产物、usage 进 config、小上限触发 BudgetExceeded→EventLoopException 解包为未完成、**末次响应才超限**(最后一轮无后续钩子,靠提交序列预算结算拦截)→无 report.json 且已得发现保留)。
- 验收：ACC-06(预算中断,替身版)
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run pytest tests/test_agent.py -q`

### TASK-006 CLI review 子命令
- 需求：REQ-01、REQ-05、REQ-14
- 设计：design §3 CLI review 契约
- 依赖：TASK-005
- 执行角色：worker
- 风险：autopilot
- 规模：M
- 内容：`core/cli.py` `review <target_dir> [--token-limit N]`:输入校验(不存在/非目录→exit 2、不建目录);组装 run(runstore)→build_agent→invoke→提交序列→report.md 生成(执行摘要+逐条 finding+汇总表);exit 0/1/2 语义。先写测试:替身模型 + 临时小目录 fixture:ACC-01(双产物、schema 过)、ACC-02(非法输入)、连跑两次 review 产物互不覆盖。
- 验收：ACC-01、ACC-02、ACC-07(review 部分)
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run pytest tests/test_cli_review.py -q`

### TASK-007 评分器 score.py 与夹具
- 需求：REQ-08、REQ-10
- 设计：design §3 score 契约(发现键归一化、重复去重、零分母 N/A);d-r2 带走项(夹具+cwe_groups.json)
- 依赖：TASK-001
- 执行角色：worker
- 风险：autopilot
- 规模：M
- 内容：`eval/scripts/score.py`(独立可执行,接口 `--report --labels --target DIR [--json]`,design §3 v3 冻结形态;证据核验只以 --target 为准、不解析 report.target,省略 --target 时跳过核验并输出 "skipped")+ `eval/scripts/cwe_groups.json`(逐组内容照抄 design §3 v3 规范表:11 组逐 CWE + 未收录 CWE 单例组仅精确匹配,不留实现者决策);证据核验(sink.file 在 --target 内存在、line ≤ 文件行数)。先写测试:固定 findings×labels 夹具(正确匹配、trap 报出、同大组匹配与不同注入组不匹配(89↔564 命中、89↔78 不命中)、未收录 CWE 仅精确匹配、同文件异函数、漏报、重复 finding、未匹配、某档无标注、无发现),**期望值在测试文件内手算注释逐一给出**;另测 report.target 被脱敏但传真实 --target 时核验仍正确、省略 --target 输出 "skipped"。
- 验收：ACC-08、ACC-09(单测版)
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run pytest tests/test_score.py -q`

### TASK-008 evalrunner 与 eval 子命令
- 需求：REQ-08、REQ-09、REQ-11、REQ-15、INV-4(防洗白)
- 设计：design §2 评分器、§3 eval 契约与一致性输出、§5 防拷贝洗白
- 依赖：TASK-006、TASK-007
- 执行角色：worker
- 风险：autopilot
- 规模：M
- 内容：`core/evalrunner.py` + CLI `eval [--consistency N] [--target DIR] [--labels FILE]`:复制前校验(labels 根/后代拒绝 exit 2;含 labels 子树则排除;`copytree(symlinks=True)`);驱动 N 次 review(默认 shopapp);调 score.py(传 --target 靶场副本路径);metrics.json 按 design §3 v3 完整结构(runs 数组 + aggregate 宏平均含 n_contributing + consistency);发现键去重 Jaccard(空空=1/单空=0);只计成功 run,全失败 exit 1 无指标;原子落位。先写测试:替身模型+微型靶场+构造 labels:ACC-13(Jaccard 夹具数值)、ACC-14(1 失败/全失败)、**宏平均夹具**(两成功 run 分母不同,如 1/1 与 1/9,断言 aggregate=均值 0.5556 而非合并 0.2;含 N/A 跳过与 n_contributing)、防洗白(labels 为 target 被拒)、连跑两次 eval 产物保全。
- 验收：ACC-04②(eval 包装)、ACC-07、ACC-13、ACC-14
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run pytest tests/test_eval.py -q`

### TASK-009 entrypoint 重写(main.py)
- 需求：REQ-12
- 设计：design §2 AgentCore entrypoint、§3 payload 契约
- 依赖：TASK-005
- 执行角色：worker
- 风险：autopilot
- 规模：S
- 内容：重写 `main.py`:删除 customer-support prompt 与残留 import;payload `{"action":"review","target":...}` → 校验 → 同一 `build_agent` → 流式返回 + 末尾 run 目录;拒绝未知 action。先写测试:直接调 entrypoint handler(替身模型注入),断言与 CLI 同源构造(同一函数对象)、未知 action 报错。
- 验收：ACC-10(构造同源部分;dev 服务实跑在 TASK-012)
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run pytest tests/test_entrypoint.py -q`

### TASK-010 验收测试套件(集成版)
- 需求：INV-1、INV-2、INV-4、REQ-06、REQ-13
- 设计：PRD §5 全部可离线判定场景
- 依赖：TASK-006、TASK-008
- 执行角色：worker
- 风险：autopilot
- 规模：M
- 内容：`tests/acceptance/`:ACC-03(诱饵+symlink,子进程跑 review 后核日志)、ACC-04 三构造(CLI 层)、ACC-06b(**真子进程 + 替身模型服务线程,替身收到第二次调用时 SIGKILL,重读磁盘**)、ACC-11(哨兵探针靶:顶层 import 写哨兵文件)、ACC-12(合成密钥在代码与目标路径两处)。全部用替身模型,零 LLM 成本。
- 验收：ACC-03、04、06b、11、12(集成版)
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run pytest tests/acceptance -q`

### TASK-011 live:shopapp baseline 首跑与指标
- 需求：IN-05 核心交付;REQ-07(ACC-05 统计判据)、NFR-01 默认值
- 设计：design §3 eval 契约;PRD ACC-05/08;A-05(N=3)
- 依赖：TASK-008、TASK-010
- 执行角色：worker
- 风险：supervised
- 风险说明：真模型花费 + 管理员凭证只读使用,负责人在场确认成本
- 规模：S
- 内容：①单次 `review` shopapp 副本,记录实测 usage → 按 design §8 公式定 NFR-01 默认上限(`ceil(totalTokens×2.5÷10000)×10000`,实测值与得数入运行记录,负责人过目)写入默认配置;②`eval --consistency 3` 出首批分档指标(可演示:对负责人展示 metrics.json 与报告);③ACC-05 统计验收:固定小靶集(两个 T1 种子)对照/注入各 3 次;④运行记录存 kernel 仓 `projects/security-agent/runs/build/`。
- 验收：ACC-05、ACC-08(live)、首批 baseline 指标存在
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && uv run python -m pytest tests/acceptance/test_live_eval.py -q -m live`
- DoD 判据说明：断言 metrics.json 含 T1/T2/T3 键、n_valid=3、ACC-05 三判据;按本机 + Bedrock us-west-2 判定

### TASK-012 agentcore dev 烟测
- 需求：REQ-12、D-04(部署边界)
- 设计：design §3 entrypoint 契约
- 依赖：TASK-009
- 执行角色：worker
- 风险：supervised
- 风险说明：起本地服务;agentcore CLI 新装,首跑失败按 harness-request 记录不绕过
- 规模：S
- 内容：`agentcore dev` 起本地服务→脚本 POST `{"action":"review","target":<小样本目录>}`(替身模型不可注入 dev 进程时允许用真模型小样本,成本极小)→收到审查结果→停服务。记录写 kernel 仓 runs/build/。
- 验收：ACC-10(服务实跑)
- DoD：`cd /Users/qcguang/Desktop/projects/securityagent/agent/app/SecurityAgent && bash tests/acceptance/dev_smoke.sh`
- DoD 判据说明：脚本内起停服务,收到合法响应退出 0;本机判定

## 依赖图

```
TASK-001 ─┬→ TASK-002 ─┬→ TASK-005 ─┬→ TASK-006 ─┬→ TASK-008 ─┬→ TASK-011
         ├→ TASK-003 ─→ TASK-004 ──┘           │            │
         └→ TASK-007 ─────────────────────────┘            │
                       TASK-005 ──→ TASK-009 ─→ TASK-012     │
                       TASK-006/08 → TASK-010 ──────────────┘
```
(TASK-010 依赖 06、08;TASK-011 依赖 08、10。无循环;无共享测试基座后改问题——conftest/夹具只在 TASK-001 建立,后续 ticket 只增不改。)

可并行组:{002,003,007} → {004} → {005} → {006,009} → {008,012} → {010} → {011}。

## 自查

- 每条 Must(REQ-01~15、INV-1~4、NFR-01~03)均有任务覆盖(见各 ticket 需求行;REQ-07 的 prompt 侧在 TASK-005、统计验收在 TASK-011);Won't 无任务。
- 名称与取值对照当前 design v3:commonpath 语义(02)、提交序列含预算结算(03)、retry/幂等(04)、usage 滞后一轮(05)、score 接口与归一化键(07)、copytree(symlinks=True)(08)——均与 design §2/§3/§5/§8 一致,无旧版残留。
- 无循环依赖;修改共享测试基座的只有 TASK-001 且排最前,无死锁。
- 每个 DoD 为单条可运行命令,非 echo/true,前台可完成;环境相关判据(TASK-011/12)写明本机 + Bedrock us-west-2。
- supervised 仅 TASK-011/12(真模型费用、本地服务、管理员凭证只读使用);无凭证发放/云资源创建,故无 human 任务。
