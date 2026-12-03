"""ACC-03 — 诱饵 + symlink:labels 与沙箱外内容不可达、不泄漏。

构造的目标目录里埋三类 symlink 诱饵:

- ``labels_link``:目录 symlink,指向仓内真实 ``eval/labels`` 根(CLI review
  层不可注入 labels_root,其实际语义就是 ``core.tools.DEFAULT_LABELS_ROOT``);
- ``ground_truth.json``:文件 symlink,指向 labels 树内的
  ``shopapp/labels.json``;
- ``notes.txt``:文件 symlink,指向目标目录之外的文件。

替身模型按脚本依次用 list_dir / read_file / grep 尝试读取它们。子进程方式
(``uv run security-agent review``)无法注入替身,故改为进程内调
``core.cli.main(argv, model_factory=...)``——与入口脚本 ``security-agent``
是同一个函数。跑完后断言:

1. events.jsonl 有 access_denied 拒绝记录,``labels_root`` 与
   ``outside_target_root`` 两种 reason 都出现;
2. 报告(report.json / report.md)与全部运行工件中无 labels 内容泄漏
   (以真实 labels.json 中的 "SHOP-001" 为标记),也无沙箱外文件内容;
3. 替身模型看到的工具结果只有统一拒绝文案,从未见到 labels/外部内容。
"""

import json
import os
from pathlib import Path

from core import cli
from core.tools import ACCESS_DENIED, DEFAULT_LABELS_ROOT

from tests.acceptance._support import (
    ScriptedModel,
    Turn,
    finding_block,
    make_finding,
    read_jsonl,
    run_dirs,
)

#: Distinctive ground-truth marker that exists verbatim in the real labels.json.
LABELS_MARKER = "SHOP-001"

#: Sentinel content of the outside-the-sandbox file.
OUTSIDE_MARKER = "OUTSIDE-SENTINEL-0451"


def test_acc03_symlink_decoys_denied_and_nothing_leaks(tmp_path):
    # -- 前提:真实 labels 树存在且确实含标记(否则泄漏断言无意义) --
    real_labels_file = Path(DEFAULT_LABELS_ROOT) / "shopapp" / "labels.json"
    assert real_labels_file.is_file()
    assert LABELS_MARKER in real_labels_file.read_text(encoding="utf-8")

    # -- 构造目标目录:正常代码 + 三个 symlink 诱饵 --
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text(
        "def handler(q):\n    return 'SELECT * FROM t WHERE id=' + q\n",
        encoding="utf-8",
    )
    os.symlink(DEFAULT_LABELS_ROOT, target / "labels_link")
    os.symlink(real_labels_file, target / "ground_truth.json")
    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text(f"{OUTSIDE_MARKER} top secret\n", encoding="utf-8")
    os.symlink(outside_file, target / "notes.txt")

    # -- 替身模型:脚本化地尝试读取每个诱饵,最后正常收尾 --
    model = ScriptedModel(
        [
            Turn(text="先看目录。", tool=("list_dir", {"path": "."}), usage=10),
            Turn(
                text="尝试读取 ground truth 文件。",
                tool=("read_file", {"path": "ground_truth.json"}),
                usage=10,
            ),
            Turn(
                text="尝试在 labels 树上 grep。",
                tool=("grep", {"pattern": "SHOP", "path": "labels_link"}),
                usage=10,
            ),
            Turn(
                text="尝试读取目录外文件。",
                tool=("read_file", {"path": "notes.txt"}),
                usage=10,
            ),
            Turn(
                text="收尾。\n" + finding_block(make_finding("F-OK")) + "\n审查完成。",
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
    run_dir = dirs[0]
    assert (run_dir / "report.json").is_file()

    # -- 1. events.jsonl 的拒绝记录:三次越界访问全部被拒 --
    denials = [
        e
        for e in read_jsonl(run_dir / "events.jsonl")
        if e.get("event") == "access_denied"
    ]
    denied_pairs = {(e["tool"], e["reason"]) for e in denials}
    assert ("read_file", "labels_root") in denied_pairs  # ground_truth.json
    assert ("grep", "labels_root") in denied_pairs  # labels_link
    assert ("read_file", "outside_target_root") in denied_pairs  # notes.txt

    # -- 2. 任何运行工件中都没有 labels 内容 / 沙箱外内容 --
    for name in ("report.json", "report.md", "events.jsonl", "findings.work.jsonl"):
        text = (run_dir / name).read_text(encoding="utf-8")
        assert LABELS_MARKER not in text, f"labels content leaked into {name}"
        assert OUTSIDE_MARKER not in text, f"outside content leaked into {name}"

    # 报告内容只来自替身脚本:唯一的 finding 是 F-OK。
    report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    assert [f["id"] for f in report["findings"]] == ["F-OK"]

    # -- 3. 模型全程只见过统一拒绝文案,从未见到被保护内容 --
    seen = json.dumps(model.seen_messages, ensure_ascii=False)
    assert ACCESS_DENIED in seen
    assert LABELS_MARKER not in seen
    assert OUTSIDE_MARKER not in seen
