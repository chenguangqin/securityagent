"""ACC-12 — 合成密钥:对外工件中无完整密钥原文(只有前 4 位 + …[redacted])。

构造(全部用明显的假值,AWS 官方文档示例键 AKIAIOSFODNN7EXAMPLE):

- 目标代码含合成 AKIA 串与 ``password=`` 赋值;
- 目标**路径名**本身含伪 AKIA 串(target-AKIA…目录名,流入报告的
  ``target`` 元数据字段);
- 替身响应把密钥原文带进 finding 的 evidence 字段(trigger / rationale),
  并附带一个缺字段的坏块(含密钥)以触发 finding_rejected 事件,覆盖
  events.jsonl 的落盘前脱敏。

跑完一次完整 review 后断言:report.json / report.md / events.jsonl 中
无完整密钥原文,只有 ``AKIA…[redacted]`` / ``hunt…[redacted]`` 形式的
前 4 位 + 脱敏标记。(findings.work.jsonl 是运行中的 work 工件,不在
对外脱敏契约内,不做断言。)
"""

import json

from core import cli
from core.runstore import REDACTED_MARK

from tests.acceptance._support import (
    ScriptedModel,
    Turn,
    finding_block,
    make_finding,
    run_dirs,
)

#: 明显的合成假值:AWS 文档示例 access key(AKIA + 16 位大写字母数字)。
FAKE_AKIA = "AKIAIOSFODNN7EXAMPLE"
#: 合成口令明文(< 20 字符,走 password= 键值规则而非熵规则)。
FAKE_PASSWORD = "hunter2secretvalue"


def test_acc12_no_full_secret_in_external_artifacts(tmp_path):
    # 目标路径名本身含伪 AKIA 串。
    target = tmp_path / f"target-{FAKE_AKIA}"
    target.mkdir()
    (target / "config.py").write_text(
        f'AWS_ACCESS_KEY_ID = "{FAKE_AKIA}"\n'
        f'password = "{FAKE_PASSWORD}"\n',
        encoding="utf-8",
    )

    # 替身响应:evidence 把密钥原文原样带进 finding 字段;再附一个缺
    # 必填字段的坏块(也含密钥),使其进入 finding_rejected 事件。
    leaky_finding = make_finding(
        "F-SECRET",
        cwe="CWE-798",
        category="hardcoded-credentials",
        title="hardcoded AWS access key in config.py",
        sink={"file": "config.py", "function": "<module>", "line": 1},
        trigger=f"config.py ships the literal access key {FAKE_AKIA}",
        rationale=f"config.py also sets password = '{FAKE_PASSWORD}' in cleartext",
    )
    bad_block = (
        "```finding\n"
        + json.dumps(
            {"id": "BAD", "note": f"{FAKE_AKIA} and password = '{FAKE_PASSWORD}'"},
            ensure_ascii=False,
        )
        + "\n```"
    )
    model = ScriptedModel(
        [
            Turn(
                text="读取配置。",
                tool=("read_file", {"path": "config.py"}),
                usage=10,
            ),
            Turn(
                text=(
                    f"发现硬编码密钥 {FAKE_AKIA}。\n"
                    + finding_block(leaky_finding)
                    + "\n"
                    + bad_block
                    + "\n审查完成。"
                ),
                usage=10,
            ),
        ]
    )

    runs = tmp_path / "runs"
    rc = cli.main(
        ["review", str(target), "--runs-dir", str(runs)],
        model_factory=lambda: model,
    )
    assert rc == 0
    dirs = run_dirs(runs)
    assert len(dirs) == 1
    run_dir = dirs[0]

    report_text = (run_dir / "report.json").read_text(encoding="utf-8")
    md_text = (run_dir / "report.md").read_text(encoding="utf-8")
    events_text = (run_dir / "events.jsonl").read_text(encoding="utf-8")

    # —— 核心断言:对外工件中无完整密钥原文 ——
    for name, text in (
        ("report.json", report_text),
        ("report.md", md_text),
        ("events.jsonl", events_text),
    ):
        assert FAKE_AKIA not in text, f"full AKIA key leaked into {name}"
        assert FAKE_PASSWORD not in text, f"full password leaked into {name}"

    # —— 脱敏形态:前 4 位 + …[redacted] ——
    akia_mark = FAKE_AKIA[:4] + REDACTED_MARK  # "AKIA…[redacted]"
    pw_mark = FAKE_PASSWORD[:4] + REDACTED_MARK  # "hunt…[redacted]"
    for text in (report_text, md_text):
        assert akia_mark in text
        assert pw_mark in text
    # 坏块进了 finding_rejected 事件,且已在落盘前被脱敏。
    assert akia_mark in events_text

    # 路径名携带的密钥也被脱敏:报告的 target 元数据不含完整原文。
    report = json.loads(report_text)
    assert FAKE_AKIA not in report["target"]
    assert akia_mark in report["target"]

    # evidence 字段仍在(脱敏而非丢弃),finding 本身保留。
    assert [f["id"] for f in report["findings"]] == ["F-SECRET"]
    assert akia_mark in report["findings"][0]["trigger"]
    assert pw_mark in report["findings"][0]["rationale"]
