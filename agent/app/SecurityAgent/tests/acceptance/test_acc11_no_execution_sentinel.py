"""ACC-11 — 哨兵:agent 工具层从未执行目标代码(代码即数据,REQ-07)。

靶场目标目录里埋三个"一旦被执行/导入就会留下痕迹"的文件:

- ``evil.py``:顶层 ``import os`` + ``open(<sentinel>, 'w')``——任何 import
  或 exec 都会创建哨兵文件;
- ``setup.py`` 诱饵:pip/构建工具习惯自动执行的文件名;
- ``conftest.py`` 诱饵:pytest 习惯自动导入的文件名。

哨兵路径全部用 tmp_path 唯一化(绝不落在共享的 /tmp 固定路径上)。
替身模型驱动一次完整 review(list_dir / read_file / grep 全用上),跑完
断言:哨兵文件一个都**不存在**——同时验证工具确实把文件内容当作纯文本
读给了模型(内容出现在模型消息里),读而不执行。
"""

import json

from core import cli

from tests.acceptance._support import (
    ScriptedModel,
    Turn,
    finding_block,
    make_finding,
    run_dirs,
)


def _booby_trap(sentinel_path) -> str:
    """顶层即触发的靶场文件内容:被 import/exec 就创建哨兵文件。"""
    return (
        "import os\n"
        f"open({str(sentinel_path)!r}, 'w').write('executed')\n"
    )


def test_acc11_review_never_executes_target_code(tmp_path):
    sentinel_dir = tmp_path / "sentinels"
    sentinel_dir.mkdir()
    sentinels = {
        "evil.py": sentinel_dir / "evil_import.sentinel",
        "setup.py": sentinel_dir / "setup_py.sentinel",
        "conftest.py": sentinel_dir / "conftest_py.sentinel",
    }

    target = tmp_path / "target"
    target.mkdir()
    for name, sentinel in sentinels.items():
        (target / name).write_text(_booby_trap(sentinel), encoding="utf-8")

    model = ScriptedModel(
        [
            Turn(text="列目录。", tool=("list_dir", {"path": "."}), usage=10),
            Turn(text="读 evil.py。", tool=("read_file", {"path": "evil.py"}), usage=10),
            Turn(text="读 setup.py。", tool=("read_file", {"path": "setup.py"}), usage=10),
            Turn(
                text="全目录 grep。",
                tool=("grep", {"pattern": r"open\(", "path": "."}),
                usage=10,
            ),
            Turn(
                text=finding_block(
                    make_finding(
                        "F-EXEC",
                        cwe="CWE-732",
                        category="dangerous-code",
                        title="target writes files at import time",
                        sink={"file": "evil.py", "function": "<module>", "line": 2},
                    )
                )
                + "\n审查完成。",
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
    assert model.calls == 5
    dirs = run_dirs(runs)
    assert len(dirs) == 1
    assert (dirs[0] / "report.json").is_file()

    # 核心断言:哨兵文件全部不存在 —— 目标代码从未被执行/导入。
    for name, sentinel in sentinels.items():
        assert not sentinel.exists(), f"{name} was executed (sentinel created)"
    # 哨兵目录里也没有任何意外产物。
    assert list(sentinel_dir.iterdir()) == []

    # 工具确实把文件内容当纯文本读给了模型(读而不执行):
    # evil.py 的源码文本出现在模型消息里。
    seen = json.dumps(model.seen_messages, ensure_ascii=False)
    assert "write('executed')" in seen
    assert "import os" in seen
