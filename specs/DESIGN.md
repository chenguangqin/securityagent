# Design: security agent 第一期(baseline + 评测闭环)

- 版本:v3(2026-12-03,d-r1 + t-r1 审查修订,见 design.revisions.md)· tier: standard · 依据:prd.md v7(tag plan-prd/2)、intake R3、tech-stack、security steering

## §1 概览

改动线:lab 仓 `agent/app/SecurityAgent/` 从 customer-support 残留模板改写为审查 agent(单一 Agent 构造 + 只读工具层 + run 产物管理),新增 CLI(review/eval 子命令);`eval/scripts/` 新增占位 score.py 与评分口径实现。不新建云资源,不改 eval/contract 与 labels。
**无新 ADR**:候选决策(发现增量解析机制、CLI 与 entrypoint 共核、落盘前脱敏过滤)均不满足三条件——可逆、半年后读码不奇怪或无真实权衡;理由就地写在相应小节。

## §2 组件与职责

| 组件 | 位置(lab 仓) | 改动 |
|---|---|---|
| Agent 构造 | `agent/app/SecurityAgent/core/agent.py` | 新增 `build_agent(target_root, run_store)`:load_model() + 审查 prompt + 只读工具;CLI 与 AgentCore entrypoint 共用(REQ-12,A-01) |
| 工具层 | `core/tools.py` | read_file / list_dir / grep 三件(D-02):每次访问先做 realpath 沙箱检查(§5),拒绝事件记入 events 日志 |
| 解析与持久化 | `core/findings.py` | 从每次模型响应文本解析 ```finding``` JSON 块 → 校验字段 → append 到工作产物;经模型调用前钩子保证先落盘后调用(REQ-06③,spike S-1) |
| Run 管理 | `core/runstore.py` | run 目录创建(唯一、互斥)、工作产物(findings.work.jsonl,append-only)、events.jsonl、完成时组装+schema 校验+原子 rename 落位 report.json/report.md、脱敏过滤 |
| CLI | `core/cli.py`(入口 `uv run security-agent`) | `review` / `eval` 子命令;输入校验;token 上限控制 |
| 评分器 | `eval/scripts/score.py`(占位,A-03)+ `core/evalrunner.py` | score.py:纯函数式比对 report×labels → 指标(讲师版可整体替换);evalrunner:复制靶场→跑 review→调 score→汇总(REQ-08~11、15) |
| AgentCore entrypoint | `agent/app/SecurityAgent/main.py` | 重写:删 customer-support 残留与 mcp_client/,payload `{"action":"review","target":...}` → 同一 build_agent(ACC-10) |
| 审查 prompt | `core/prompts/review_v1.md` | 单一提示(版本号入 config):角色、只读纪律、finding 块输出格式(对齐契约字段)、代码即数据(REQ-07)、密钥脱敏指令 |

存储选型:全部文件态(runs/<run_id>/ 目录),无 DB——单机单用户 CLI,文件态即满足 REQ-14/06,引入 DB 是无谓复杂度。

## §3 接口契约(inline)

- CLI review:`uv run security-agent review <target_dir> [--token-limit N]`;exit 0 = 成功完成,2 = 输入非法(不建 run 目录,REQ-05),1 = run 未完成(超限/异常)。产物 `runs/<run_id>/`:`report.json`(最终,过契约校验)、`report.md`、`findings.work.jsonl`(工作产物)、`events.jsonl`(NFR-03)。
- CLI eval:`uv run security-agent eval [--consistency N] [--target DIR] [--labels FILE]`(默认 shopapp);产物 `runs/<run_id>/metrics.json` + stdout 摘要;exit 1 当无任何成功 run(REQ-15)。
- findings 契约:`eval/contract/findings.schema.json`(外部,不可改);report.json 顶层含 target/run_id/config/usage/elapsed_s/findings。
- finding 块(模型→解析器约定):响应文本中 ```finding {JSON} ``` 围栏块,字段即契约 finding 对象;解析失败的块记 events 日志并忽略(不中断 run)。
- score.py:`python3 score.py --report report.json --labels labels.json --target DIR [--json]` → stdout 指标 JSON;`--target` 为被审目标目录(证据核验的唯一依据,由 evalrunner 传靶场副本路径;**不用 report.target 解析**——该字段可能被脱敏;省略 `--target` 时跳过证据核验并在输出以 `evidence_verifiable_rate: "skipped"` 标注):`{per_tier: {T1: {recall, precision}|"N/A", ...}, overall_precision, unmatched, evidence_verifiable_rate, n_findings}`;口径 = PRD REQ-08。**发现键归一化规则**(评分与一致性共用):file = 相对目标根 + `os.path.normpath`(大小写保留);function = 去首尾空白精确匹配(`Class.method` 形式原样);CWE 大类 = 数据文件 `cwe_groups.json`,**规范内容逐组如下**(覆盖 labels 全部 13 个 CWE + 常见邻近值;可被讲师版替换):sql-injection{89,564,943}、command-injection{77,78,88}、code-injection{94,95,96,917}、path-traversal{22,23,35,36,73}、deserialization{502}、ssrf{441,918}、authz{284,285,566,639,862,863}、business-logic{840,841}、hardcoded-secrets{259,321,547,798}、weak-crypto{326,327,330,331,338}、input-validation{20,915,1284}。**未收录 CWE 的处理**:各自构成单例组,仅与完全相同的 CWE 匹配。**重复处理**:评分与一致性计算前,findings 按发现键去重(重复命中同一键只计一次:TP 至多 1、不叠加误报);recall 分子按 label 唯一命中数。讲师版到位后同接口替换。
- entrypoint payload:`{"action": "review", "target": "<dir>"}` → 流式文本 + 末尾 run 目录路径;同一 build_agent,不独立维护 prompt/工具(ACC-10)。
- metrics.json 完整结构:`{runs: [{run_id, status, metrics|null}], aggregate: {...}, consistency: {n_requested, n_valid, per_run_status, jaccard_pairs}}`(REQ-11/15;发现键去重;空空=1,单空=0)。**聚合口径 = 宏平均**:aggregate 的每个指标取各成功 run 该指标数值的算术平均;某 run 该指标为 N/A 则跳过该 run 并在 `aggregate.n_contributing.<指标>` 记录参与数;全部 N/A 时该指标输出 "N/A"。不做合并计数(pooled)——跨 run 重复发现会被重复计,且宏平均与一致性的"run 间比较"解读一致。

## §4 状态与并发

唯一有状态实体:**run 产物目录**(文件态)。

- 并发:两个 CLI 进程同时启动——run_id = `<UTC 时间戳>-<pid>-<4 位随机>`,目录用独占创建(已存在即重试新 id);互不共享可变状态。
- 重复提交:每次调用新目录(REQ-14),旧产物只读不触碰;ACC-07 推演:eval×2 + review×2 → 4 个独立目录,全部可读。
- 重启/强杀:工作产物 append-only JSONL,每次模型调用前 flush+fsync(REQ-06③ 边界:发起 HTTP 请求前已落盘,到达服务端晚于发起,义务自然满足);**成功提交点唯一 = report.json 的原子落位**:提交顺序固定为 解析→预算结算→脱敏→schema 校验→report.md 落位→最后 `os.rename` 落位 report.json;json 落位前任何时刻强杀(含 md 已落、json 未落的窗口)run 均为未完成,json 落位后不再有任何可失败步骤(REQ-01/06①②,ACC-06/06b;"json 在而 md 不在"不可能出现)。
- 生效/失效:无缓存,无失效传播问题;metrics.json 只在 eval 正常结束时写出(同原子落位)。
- 无状态部分:agent 本身、评分器均为纯函数式(输入→输出),一句话说明即可。

## §5 安全

- 沙箱(INV-2/INV-4):工具层每次访问先 `os.path.realpath` 解析,再做两道**路径组件级**包含判断(`os.path.commonpath([root, candidate]) == root` 语义,非字符串前缀——拒绝 `/tmp/app-private` 冒充 `/tmp/app` 前缀的同名兄弟绕过):①candidate 必须在 target_root 组件树内;②candidate 不得在 labels_root(默认 `<lab仓>/eval/labels` 的 realpath,CLI 启动时解析,可配)组件树内——**②优先,与目标根包含关系无关**(ACC-04 三构造);拒绝记 events 日志。
- 防拷贝洗白(INV-4 延伸,评分器侧):evalrunner 在复制靶场**之前**校验目标:目标的 realpath 是 labels_root 或其后代 → 拒绝(exit 2);目标组件树内含 labels_root → 复制时排除该子树;复制一律不解引用符号链接(`shutil.copytree(symlinks=True)`),指向 labels 的链接在副本中保持为链接,由工具层 realpath 检查拦截。CLI review 直接路径同规则。
- 不执行目标代码(INV-1):工具层无 exec/import 能力;grep 为纯文本扫描(Python 实现,不 shell out 到目标目录内可执行物);解析器只处理文本。ACC-11 哨兵验收。
- 密钥脱敏(REQ-13):落盘前过滤器(runstore 统一出口)对**完整报告对象的全部字符串字段**(含 target、run_id、config、usage 等报告级元数据,递归遍历)、markdown 全文、events 日志行做正则扫描(AKIA/ASIA 前缀、PEM 块、`(password|secret|token)\s*[:=]` 后接串、≥20 位高熵串),命中替换为前 4 位 + `…[redacted]`;**脱敏先于 schema 校验执行**(校验的就是将落盘的内容);prompt 层同时要求模型主动脱敏(双保险,硬保证在过滤器)。
- 凭证:AWS 默认凭证链,不落文件;本期仅 Bedrock InvokeModel 调用;当前为管理员级 IAM user——最小权限专用凭证(仅 bedrock:InvokeModel 的 profile/角色)登记 §8 遗留,不在本期(与 steering security 的只读使用纪律一致)。
- 提示注入(REQ-07):prompt 声明代码即数据 + 工具结果包裹为引用块;baseline 无结构化隔离组件(组件轮的"抗注入处理"),ACC-05 统计验收兜底。

## §6 PRD 问题回答

PRD §7 无归属"设计"的开放问题(Q-01 score.py 到位时间归负责人;A-03 占位方案本设计已落实)。

## §7 需求覆盖(REQ → 落点)

| REQ | 落点 |
|---|---|
| REQ-01 | cli.py review + runstore(report.json/report.md) |
| REQ-02 | tools.py 三件只读工具,agent 无其他工具 |
| REQ-03 | findings.py 字段校验 + runstore 契约校验 |
| REQ-04 | runstore:config(模型 ID/参数/prompt 版本/组件开关)、usage(Strands 回调累计 token;费用 = token×单价表)、elapsed_s |
| REQ-05 | cli.py 输入校验,exit 2,不建目录 |
| REQ-06 ①②③ | runstore:原子 rename(①②)+ 调用前钩子 flush+fsync 工作产物(③,spike S-1) |
| REQ-07 | prompt 代码即数据 + 工具结果引用块包裹 |
| REQ-08 | score.py(口径按 PRD;N/A 判定) |
| REQ-09 | evalrunner:mktemp 复制靶场再审 |
| REQ-10 | score.py 证据核验(文件存在 + 行号范围) |
| REQ-11 | evalrunner:发现键归一去重 + 两两 Jaccard(空集规则) |
| REQ-12 | build_agent 共核;main.py 只做 payload 适配 |
| REQ-13 | runstore 脱敏过滤器(统一落盘出口) |
| REQ-14 | runstore 独占目录创建 |
| REQ-15 | evalrunner:只统计存在 report.json 的 run;n_valid、per_run_status;全失败 exit 1 |
| INV-1/2/4 | §5 工具层;INV-3 runstore 校验后才 rename |
| NFR-01 | cli.py --token-limit + Strands 回调累计,超限抛 BudgetExceeded → 未完成路径 |
| NFR-02 | config 记录(REQ-04 落点) |
| NFR-03 | events.jsonl(工具调用/模型调用/持久化/拒绝事件) |

## §8 风险与遗留

| 项 | 说明 |
|---|---|
| spike S-1 | **已验证 PASS**(runs/spikes/SPIKE-S1-S2.md,2026-12-03):`AfterModelCallEvent.stop_response.message` 取响应文本,钩子内持久化严格先于下次 `BeforeModelCallEvent`;注意 AfterModelCallEvent 的 retry 语义(retry=True 时跳过持久化,带入 tasks) |
| spike S-2 | **已验证 PASS**(同上):自定义 `Model` 子类(实现 stream/get_config/update_config/structured_output)可完整驱动 Agent 两轮 loop,ACC-06b 替身可行,无需 HTTP mock 预案 |
| spike S-3 | **已验证 PASS,带三个实现约束**(runs/spikes/SPIKE-S1-S2.md,2026-12-03):①usage 经 `event_loop_metrics.accumulated_usage` 可得但在 After 钩子时刻滞后一轮→预算检查接受一轮滞后(超限至多多打一轮即停,仍满足 NFR-01);②钩子异常可中断 loop 且不再发起调用,但包装为 EventLoopException→CLI 解包识别;③After 事件数可多于调用数(异常清理路径)→findings 持久化幂等。末次响应超限时不提交最终报告:由提交序列中的"预算结算"步骤保证(d-r2 带走项,进 tasks DoD) |
| 遗留 | 最小权限 Bedrock 凭证(见 §5);多副本/并发服务化不在本期(单机 CLI);讲师 score.py 口径差异风险(REQ-08 已定以讲师版为准并登记差异);agentcore dev 在本机的可用性未实测(bootstrap 刚建,ACC-10 执行时验证) |

## 自查摘要

- §4 反例推演:并发同启(独占创建重试)、重复提交(新目录)、强杀于"工作产物已写/未写 final"之间(rename 原子性,最终名不存在即未完成)——均有机制与可观察结果。
- 与 PRD §5 验收逐条对照:ACC-01~14 每条在 §2/§3/§5 有承接机制;与 tech-stack [fixed]/[decided]、approvals 决定无冲突。
- §7 覆盖全部 15 REQ + 4 INV + 3 NFR,无 Won't 项混入。
- 外部事实来源:Bedrock 模型列表与连通性(intake 代码现状,2026-12-03 实测)、agentcore 工程结构与依赖(lab 仓实物,`uv sync` 实测通过)、findings 契约(eval/contract 实物)、Strands 钩子时序/模型替身/usage 与预算传播(spike S-1/S-2/S-3 全部实测 PASS);设计不再依赖未实测外部行为。
- d-r2 带走项(进 tasks):评分夹具(固定 findings×labels + 独立手算期望值,覆盖重复/trap/未匹配/零分母)与 cwe_groups.json 实际映射进评分器 ticket 的 DoD;末次响应超限不提交最终报告进 runstore ticket 的 DoD;ACC-12 保留"密钥在目标路径/报告级元数据"用例。
- NFR-01 默认上限定值公式(t-r1 T1-05):`default_token_limit = ceil(实测单次 review 的 totalTokens × 2.5 ÷ 10000) × 10000`,实测值与得数记录于 runs/build 记录,负责人过目后写入默认配置。
