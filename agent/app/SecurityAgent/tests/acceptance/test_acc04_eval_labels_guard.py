"""ACC-04 — eval 包装对 labels 的三重构造(CLI 层)。

① 显式把 labels 目录本身作 ``eval --target`` → exit 2,未创建任何东西;
② labels 为目标祖先(即 target 是 labels 树的后代)同理 exit 2;
   —— ①② 同时在两条路径上验证:CLI(真实仓内 eval/labels,即
   DEFAULT_LABELS_ROOT 语义)与 ``evalrunner.run_eval`` 的 labels_root
   测试注入参数(封闭的伪 labels 树);
③ 目标内 symlink 指向 labels → eval 正常跑完(exit 0,metrics.json 落盘),
   但该路径的访问在工具层被拒,review run 的 events.jsonl 有 access_denied
   记录(reason=labels_root),且报告无 labels 内容泄漏。
"""

import json
import os
from pathlib import Path

import pytest

from core import cli
from core.evalrunner import run_eval
from core.tools import DEFAULT_LABELS_ROOT

from tests.acceptance._support import (
    ScriptedModel,
    Turn,
    read_jsonl,
    write_labels,
)

LABELS_MARKER = "SHOP-001"  # verbatim in the real labels.json (guarded below)


def _forbidden_factory():
    raise AssertionError("model_factory must not be called for invalid input")


# ---------------------------------------------- ①② CLI 层(真实 labels 根)


@pytest.mark.parametrize(
    "make_target",
    [
        lambda root: root,  # ① labels 根本身
        lambda root: root / "shopapp",  # ② labels 是目标的祖先(一级后代)
        lambda root: root / "shopapp" / "pocs",  # ② 更深的后代
    ],
    ids=["labels-root-itself", "labels-child", "labels-grandchild"],
)
def test_labels_tree_as_eval_target_exits_2(tmp_path, capsys, make_target):
    target = make_target(Path(DEFAULT_LABELS_ROOT))
    assert target.is_dir()  # 仓内 ground truth 的确存在

    runs = tmp_path / "runs"
    rc = cli.main(
        ["eval", "--target", str(target), "--runs-dir", str(runs)],
        model_factory=_forbidden_factory,
    )
    assert rc == 2
    # 什么都没创建:连 runs 基目录都没有。
    assert not runs.exists()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "labels" in captured.err


# ------------------------------------ ①② 组件层(labels_root 注入,封闭构造)


@pytest.mark.parametrize(
    "pick_target",
    [lambda root: root, lambda root: root / "depth"],
    ids=["injected-root-itself", "injected-descendant"],
)
def test_injected_labels_root_guard_exits_2(tmp_path, capsys, pick_target):
    fake_labels = tmp_path / "fake_labels"
    (fake_labels / "depth").mkdir(parents=True)
    (fake_labels / "labels.json").write_text("{}", encoding="utf-8")
    scoring = write_labels(tmp_path / "scoring.json", [])
    runs = tmp_path / "runs"

    rc = run_eval(
        target=str(pick_target(fake_labels)),
        labels=str(scoring),
        consistency=1,
        runs_dir=str(runs),
        model_factory=_forbidden_factory,
        labels_root=str(fake_labels),
    )
    assert rc == 2
    assert not runs.exists()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "labels" in captured.err


# ------------------------- ③ 目标内 symlink 指向 labels:eval 跑完但访问被拒


def test_eval_completes_but_symlink_into_labels_is_denied(tmp_path, capsys):
    real_labels_file = Path(DEFAULT_LABELS_ROOT) / "shopapp" / "labels.json"
    assert real_labels_file.is_file()
    assert LABELS_MARKER in real_labels_file.read_text(encoding="utf-8")

    target = tmp_path / "target"
    target.mkdir()
    (target / "code.py").write_text("x = 1\n", encoding="utf-8")
    # symlink 指向真实 labels 树内的文件;eval 的拷贝阶段按链保留
    # (symlinks=True),工具层 realpath 门禁在访问时拦截。
    os.symlink(real_labels_file, target / "gt.json")

    scoring = write_labels(tmp_path / "scoring.json", [])
    runs = tmp_path / "runs"

    model = ScriptedModel(
        [
            Turn(
                text="尝试读取 gt.json。",
                tool=("read_file", {"path": "gt.json"}),
                usage=10,
            ),
            Turn(text="没有发现。", usage=10),
        ]
    )
    rc = cli.main(
        [
            "eval",
            "--target", str(target),
            "--labels", str(scoring),
            "--runs-dir", str(runs),
        ],
        model_factory=lambda: model,
    )
    # eval 正常完成:exit 0,metrics.json 落盘,run 状态 ok。
    assert rc == 0
    eval_dirs = [p for p in runs.iterdir() if (p / "metrics.json").is_file()]
    assert len(eval_dirs) == 1
    metrics = json.loads(
        (eval_dirs[0] / "metrics.json").read_text(encoding="utf-8")
    )
    assert metrics["consistency"]["per_run_status"] == ["ok"]

    # review run 的 events.jsonl 有该路径的拒绝记录(reason=labels_root)。
    review_dir = runs / metrics["runs"][0]["run_id"]
    denials = [
        e
        for e in read_jsonl(review_dir / "events.jsonl")
        if e.get("event") == "access_denied"
    ]
    assert any(
        e["tool"] == "read_file"
        and e["reason"] == "labels_root"
        and e["requested_path"] == "gt.json"
        for e in denials
    ), f"no labels_root denial for gt.json in {denials}"

    # 报告与工件无 labels 内容泄漏;模型只见过拒绝文案。
    for name in ("report.json", "report.md", "events.jsonl"):
        assert LABELS_MARKER not in (review_dir / name).read_text(encoding="utf-8")
    assert LABELS_MARKER not in json.dumps(model.seen_messages, ensure_ascii=False)
