"""S4 双 lens 审查处置单的回归测试(集中存放).

每个测试的注释标注对应处置单编号(S01/S03/S05/S07/S06+COR-03/S08/S10/S11/
COR-01/COR-04/COR-05/COR-06/COR-08/S04)。score.py 的两条修复
(COR-02、COR-07/S09)的回归测试在 tests/test_score.py 中,紧挨其既有口径
测试与手算 docstring。

模型替身沿用 tests/test_agent.py 的 ScriptedModel/Turn(入口测试
tests/test_entrypoint.py 的同一惯例)。
"""

import json
import os
import sys
from pathlib import Path

import pytest

import core.agent
import main as agent_main
from core import cli, evalrunner
from core.findings import parse_findings, validate_finding
from core.runstore import (
    REDACTED_MARK,
    RunStore,
    redact_obj,
    redact_text,
)
from core.tools import (
    ACCESS_DENIED,
    MAX_GREP_LINE_CHARS,
    MAX_GREP_MATCHES,
    MAX_GREP_PATTERN_CHARS,
    MAX_READ_BYTES,
    SandboxTools,
)
from tests.test_agent import ScriptedModel, Turn, finding_block, make_finding

FAKE_AKIA = "AKIAIOSFODNN7EXAMPLE"  # AWS 文档示例假密钥


class RecorderStub:
    def __init__(self):
        self.events = []

    def record(self, event):
        self.events.append(event)


def read_jsonl(path: Path):
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def write_labels(path: Path, findings) -> Path:
    path.write_text(
        json.dumps({"app": "micro", "findings": list(findings)}, ensure_ascii=False),
        encoding="utf-8",
    )
    return path


def all_denials(runs: Path):
    denials = []
    for d in runs.iterdir() if runs.exists() else []:
        for e in read_jsonl(d / "events.jsonl"):
            if e.get("event") == "access_denied":
                denials.append(e)
    return denials


# =====================================================================
# S01 (blocker) — 大小写别名绕过:文件系统身份判断
# =====================================================================


def test_case_alias_of_labels_rejected(tmp_path):
    """大小写不敏感 FS 上 LABELS 别名路径同样被拒(reason=labels_root)."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text("x = 1\n", encoding="utf-8")
    labels = app / "labels"  # labels 物理位于 target 内:修前别名可绕过
    labels.mkdir()
    (labels / "gt.json").write_text('{"answer": 42}\n', encoding="utf-8")

    alias = app / "LABELS"
    if not (
        alias.exists() and os.path.samestat(os.stat(alias), os.stat(labels))
    ):
        pytest.skip("case-sensitive filesystem: no case alias to exercise")

    recorder = RecorderStub()
    tools = SandboxTools(
        target_root=app, labels_root=labels, event_recorder=recorder
    )

    assert tools.read_file("LABELS/gt.json") == ACCESS_DENIED
    assert tools.read_file(str(alias / "gt.json")) == ACCESS_DENIED
    assert tools.list_dir("LABELS") == ACCESS_DENIED
    assert tools.grep("answer", "LABELS") == ACCESS_DENIED

    reasons = {
        e["reason"] for e in recorder.events if e["event"] == "access_denied"
    }
    assert reasons == {"labels_root"}
    # 正常文件不受影响。
    assert "x = 1" in tools.read_file("main.py")


# =====================================================================
# S03 (major) — 硬链接洗白:labels 文件 inode 集合
# =====================================================================


def test_hardlinked_labels_file_rejected(tmp_path):
    labels = tmp_path / "labels"
    labels.mkdir()
    secret = labels / "gt.json"
    secret.write_text('{"marker": "LBLSECRET777"}\n', encoding="utf-8")
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text("x = 1\n", encoding="utf-8")
    os.link(secret, app / "innocent.json")  # 硬链接:realpath 看不出来

    recorder = RecorderStub()
    tools = SandboxTools(
        target_root=app, labels_root=labels, event_recorder=recorder
    )

    assert tools.read_file("innocent.json") == ACCESS_DENIED
    assert any(
        e.get("reason") == "labels_hardlink" and e["tool"] == "read_file"
        for e in recorder.events
    )
    # grep 也不读硬链接文件(整树扫描时跳过)。
    out = tools.grep("LBLSECRET", ".")
    assert "LBLSECRET777" not in out


def test_missing_labels_root_means_empty_hardlink_set(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "a.py").write_text("x = 1\n", encoding="utf-8")
    tools = SandboxTools(
        target_root=app, labels_root=tmp_path / "no-such-labels"
    )
    assert tools._labels_file_ids == frozenset()
    assert "x = 1" in tools.read_file("a.py")


# =====================================================================
# S10/S11 (major) — 资源上限
# =====================================================================


@pytest.fixture
def small_app(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text("x = 1\n", encoding="utf-8")
    labels = tmp_path / "labels"
    labels.mkdir()
    return app, labels


def test_read_file_too_large_rejected(small_app):
    app, labels = small_app
    big = app / "big.bin"
    with open(big, "wb") as f:  # 稀疏文件:st_size 超限即可
        f.seek(MAX_READ_BYTES)
        f.write(b"x")
    tools = SandboxTools(target_root=app, labels_root=labels)
    result = tools.read_file("big.bin")
    assert result.startswith("ERROR")
    assert "too large" in result


def test_grep_pattern_too_long_rejected(small_app):
    app, labels = small_app
    tools = SandboxTools(target_root=app, labels_root=labels)
    result = tools.grep("a" * (MAX_GREP_PATTERN_CHARS + 1), ".")
    assert result.startswith("ERROR")
    assert "pattern too long" in result


def test_grep_long_line_truncated_for_matching(small_app):
    app, labels = small_app
    (app / "long.txt").write_text(
        "b" * (MAX_GREP_LINE_CHARS + 2000) + "NEEDLE\n", encoding="utf-8"
    )
    tools = SandboxTools(target_root=app, labels_root=labels)
    # 截断点之后的内容不参与匹配。
    assert tools.grep("NEEDLE", "long.txt") == "no matches found"
    hit = tools.grep("b{10}", "long.txt")
    (line,) = hit.splitlines()
    assert len(line) == len("long.txt:1:") + MAX_GREP_LINE_CHARS


def test_grep_match_count_capped(small_app):
    app, labels = small_app
    (app / "many.txt").write_text(
        "needle\n" * (MAX_GREP_MATCHES + 50), encoding="utf-8"
    )
    tools = SandboxTools(target_root=app, labels_root=labels)
    lines = tools.grep("needle", "many.txt").splitlines()
    assert len(lines) == MAX_GREP_MATCHES + 1  # 500 条匹配 + 1 条截断提示
    assert "truncated" in lines[-1]


# =====================================================================
# COR-06 (major) — 成功工具调用也记事件
# =====================================================================


def test_successful_tool_calls_record_tool_call_events(small_app):
    app, labels = small_app
    recorder = RecorderStub()
    tools = SandboxTools(
        target_root=app, labels_root=labels, event_recorder=recorder
    )

    tools.list_dir(".")
    tools.read_file("main.py")
    tools.grep("x", ".")

    calls = [e for e in recorder.events if e["event"] == "tool_call"]
    assert [e["tool"] for e in calls] == ["list_dir", "read_file", "grep"]
    for e in calls:
        assert isinstance(e["result_size"], int) and e["result_size"] > 0
        assert "requested_path" in e
    assert calls[2]["pattern"] == "x"

    # 拒绝仍只记 access_denied,不重复记 tool_call。
    n_calls_before = len(calls)
    assert tools.read_file("/etc/hosts") == ACCESS_DENIED
    assert (
        len([e for e in recorder.events if e["event"] == "tool_call"])
        == n_calls_before
    )
    assert recorder.events[-1]["event"] == "access_denied"


# =====================================================================
# S05 (blocker) — 工作产物落盘前脱敏
# =====================================================================


def test_append_finding_redacts_before_disk(tmp_path):
    store = RunStore(base_dir=tmp_path / "runs")
    finding = make_finding(
        id="F-LEAK", trigger=f"ships the literal key {FAKE_AKIA}"
    )
    store.append_finding(finding)
    raw = store.findings_work_path.read_text(encoding="utf-8")
    assert FAKE_AKIA not in raw
    assert "AKIA" + REDACTED_MARK in raw


# =====================================================================
# S07 (major) — 字典键名也脱敏
# =====================================================================


def test_redact_obj_redacts_dict_keys():
    out = redact_obj({FAKE_AKIA: "x"})
    assert FAKE_AKIA not in out
    assert out == {"AKIA" + REDACTED_MARK: "x"}


# =====================================================================
# S06/COR-03 (major) — 脱敏正则补强
# =====================================================================


def test_redact_quoted_kv_forms():
    # JSON 字符串形态:键与值都带双引号。
    red = redact_text('{"password": "hunter2"}')
    assert "hunter2" not in red
    assert "hunt" + REDACTED_MARK in red
    # 单引号键/值 + '=' 分隔。
    red2 = redact_text("'secret' = 'swordfish99'")
    assert "swordfish99" not in red2
    # 扩展键:api_key 等。
    red3 = redact_text("api_key=sk-shortvalue")
    assert "sk-shortvalue" not in red3


def test_redact_obj_sensitive_key_values_fully_replaced():
    out = redact_obj({"password": "hunter2"})
    assert out["password"] == "hunt" + REDACTED_MARK
    # 键名大小写/引号归一后命中;短值也整体替换。
    out2 = redact_obj({'"Api_Key"': "k1"})
    (key,) = out2
    assert out2[key] == "k1" + REDACTED_MARK


def test_high_entropy_with_separators_redacted_but_identifiers_spared():
    secret = "aB3/dE4/fG5/hI6/jK7/lM8"
    red = redact_text(f"leak {secret} end")
    assert secret not in red
    assert "aB3/" + REDACTED_MARK in red
    # 纯路径不误伤。
    assert redact_text("/usr/local/bin/python") == "/usr/local/bin/python"
    # run id / kebab-case 标识符不误伤。
    rid = "20261203T101530Z-84274-dpe6"
    assert redact_text(rid) == rid
    assert (
        redact_text("missing-required-fields") == "missing-required-fields"
    )


# =====================================================================
# COR-05 部分 (major) — usage 费用估算
# =====================================================================


def test_commit_adds_estimated_cost(tmp_path):
    store = RunStore(base_dir=tmp_path / "runs")
    store.commit(
        target="t",
        findings=[make_finding(id="F1")],
        usage={
            "inputTokens": 1_000_000,
            "outputTokens": 100_000,
            "totalTokens": 1_100_000,
        },
    )
    report = json.loads(store.report_json_path.read_text(encoding="utf-8"))
    # 1_000_000×3/1e6 + 100_000×15/1e6 = 3.0 + 1.5 = 4.5
    assert report["usage"]["estimated_cost_usd"] == pytest.approx(4.5)


def test_commit_omits_cost_without_token_fields(tmp_path):
    store = RunStore(base_dir=tmp_path / "runs")
    store.commit(target="t", findings=[], usage={"cost_usd": 0.1})
    report = json.loads(store.report_json_path.read_text(encoding="utf-8"))
    assert "estimated_cost_usd" not in report["usage"]


# =====================================================================
# COR-04 (major) — sink.file 路径语义校验
# =====================================================================


def test_invalid_sink_paths_are_bad_blocks():
    good = make_finding(id="G1")
    bad_abs = make_finding(id="B1", sink={"file": "/etc/passwd"})
    bad_esc = make_finding(id="B2", sink={"file": "../escape.py", "line": 3})
    text = "\n".join(
        finding_block(f) for f in (good, bad_abs, bad_esc)
    )
    findings, rejects = parse_findings(text)
    assert [f["id"] for f in findings] == ["G1"]
    assert [r["reason"] for r in rejects] == [
        "invalid-sink-path",
        "invalid-sink-path",
    ]
    assert validate_finding(good) == []
    assert validate_finding(bad_abs)
    # normpath 后以 .. 开头(如 a/../../x)同样是逃逸。
    assert validate_finding(make_finding(id="B3", sink={"file": "a/../../x.py"}))


def test_invalid_sink_path_block_logged_and_ignored(tmp_target, tmp_path):
    """e2e: 坏块记 finding_rejected(reason=invalid-sink-path)且不进报告."""
    good = make_finding(id="G1")
    bad = make_finding(id="B1", sink={"file": "/etc/passwd"})
    runs = tmp_path / "runs"
    rc = cli.main(
        ["review", str(tmp_target), "--runs-dir", str(runs)],
        model_factory=lambda: ScriptedModel(
            [Turn(text=finding_block(good) + "\n" + finding_block(bad), usage=10)]
        ),
    )
    assert rc == 0
    (run_dir,) = [p for p in runs.iterdir() if p.is_dir()]
    report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    assert [f["id"] for f in report["findings"]] == ["G1"]
    events = read_jsonl(run_dir / "events.jsonl")
    assert any(
        e.get("type") == "finding_rejected"
        and e.get("reason") == "invalid-sink-path"
        for e in events
    )


# =====================================================================
# COR-05 (major) — config 补全:model_params + components
# =====================================================================


def test_built_agent_config_has_model_params_and_components(tmp_target, tmp_path):
    class ParamModel(ScriptedModel):
        def get_config(self):
            return {"model_id": "fake-model", "temperature": 0.2, "max_tokens": 64}

    store = RunStore(base_dir=tmp_path / "runs")
    built = core.agent.build_agent(
        tmp_target,
        store,
        model=ParamModel([Turn(text="ok", usage=1)]),
        token_limit=100,
    )
    cfg = built.config
    assert cfg["model_id"] == "fake-model"
    assert cfg["model_params"] == {"temperature": 0.2, "max_tokens": 64}
    comp = cfg["components"]
    assert comp["tools"] == ["read_file", "list_dir", "grep"]
    assert set(comp["hooks"]) == {"BudgetHook", "PersistHooks"}
    assert comp["prompt"] == "review_v1"


# =====================================================================
# COR-01 (major) — 预算全入口生效
# =====================================================================


def test_eval_review_runs_get_default_token_limit(
    tmp_target, tmp_path, monkeypatch
):
    captured = {}

    def spy(target_root, run_store, model=None, token_limit=None, labels_root=None):
        captured["token_limit"] = token_limit
        return core.agent.build_agent(
            target_root,
            run_store,
            model=model,
            token_limit=token_limit,
            labels_root=labels_root,
        )

    monkeypatch.setattr(evalrunner, "build_agent", spy)
    labels = write_labels(tmp_path / "labels.json", [])
    rc = evalrunner.run_eval(
        target=str(tmp_target),
        labels=str(labels),
        consistency=1,
        runs_dir=str(tmp_path / "runs"),
        model_factory=lambda: ScriptedModel([Turn(text="没有发现。", usage=5)]),
    )
    assert rc == 0
    assert captured["token_limit"] == cli.DEFAULT_TOKEN_LIMIT


def test_eval_run_records_budget_exceeded(tmp_target, tmp_path, capsys):
    labels = write_labels(tmp_path / "labels.json", [])
    runs = tmp_path / "runs"
    rc = evalrunner.run_eval(
        target=str(tmp_target),
        labels=str(labels),
        consistency=1,
        runs_dir=str(runs),
        model_factory=lambda: ScriptedModel([Turn(text="收尾。", usage=500)]),
        token_limit=50,
    )
    assert rc == 1  # 唯一一次 run 因预算超限而失败
    assert "budget_exceeded" in capsys.readouterr().err
    events = [
        e for d in runs.iterdir() if d.is_dir() for e in read_jsonl(d / "events.jsonl")
    ]
    assert any(
        e.get("type") == "run_incomplete"
        and e.get("reason") == "budget_exceeded"
        for e in events
    )


def test_entrypoint_default_token_limit_applies(tmp_target, tmp_path, monkeypatch):
    captured = {}

    def spy(target_root, run_store, model=None, token_limit=None, labels_root=None):
        captured["token_limit"] = token_limit
        return core.agent.build_agent(
            target_root,
            run_store,
            model=model,
            token_limit=token_limit,
            labels_root=labels_root,
        )

    monkeypatch.setattr(agent_main, "build_agent", spy)
    result = agent_main.handle_review(
        {"action": "review", "target": str(tmp_target)},
        model=ScriptedModel([Turn(text="完成。", usage=5)]),
        runs_base=tmp_path / "runs",
    )
    assert "error" not in result
    assert captured["token_limit"] is not None
    assert captured["token_limit"] == cli.DEFAULT_TOKEN_LIMIT


# =====================================================================
# COR-08 (major) — 提交后输出不可失败
# =====================================================================


class _BrokenStdout:
    def write(self, s):
        raise BrokenPipeError("simulated closed pipe")

    def flush(self):
        raise BrokenPipeError("simulated closed pipe")


def test_review_exit_0_when_stdout_broken(tmp_target, tmp_path, monkeypatch):
    runs = tmp_path / "runs"
    monkeypatch.setattr(sys, "stdout", _BrokenStdout())
    rc = cli.main(
        ["review", str(tmp_target), "--runs-dir", str(runs)],
        model_factory=lambda: ScriptedModel(
            [Turn(text=finding_block(make_finding(id="F1")), usage=10)]
        ),
    )
    assert rc == 0
    (run_dir,) = [p for p in runs.iterdir() if p.is_dir()]
    assert (run_dir / "report.json").is_file()  # run 已提交


def test_eval_exit_0_when_stdout_broken(tmp_target, tmp_path, monkeypatch):
    labels = write_labels(tmp_path / "labels.json", [])
    runs = tmp_path / "runs"
    monkeypatch.setattr(sys, "stdout", _BrokenStdout())
    rc = evalrunner.run_eval(
        target=str(tmp_target),
        labels=str(labels),
        consistency=1,
        runs_dir=str(runs),
        model_factory=lambda: ScriptedModel([Turn(text="没有发现。", usage=5)]),
    )
    assert rc == 0
    assert list(runs.glob("*/metrics.json"))  # metrics.json 已落盘


# =====================================================================
# S08 (major) — main.py 出口脱敏
# =====================================================================


def test_entrypoint_response_redacted(tmp_path):
    target = tmp_path / f"target-{FAKE_AKIA}"
    target.mkdir()
    (target / "a.py").write_text("x = 1\n", encoding="utf-8")
    model = ScriptedModel(
        [Turn(text=f"审查完成,目录名中的 {FAKE_AKIA} 已记录。", usage=5)]
    )
    result = agent_main.handle_review(
        {"action": "review", "target": str(target)},
        model=model,
        runs_base=tmp_path / "runs",
    )
    assert "error" not in result
    assert FAKE_AKIA not in result["response"]
    assert "AKIA" + REDACTED_MARK in result["response"]
    # 响应仍以 run_dir 路径结尾(脱敏不破坏契约)。
    assert result["response"].rstrip().endswith(result["run_dir"])


# =====================================================================
# S04 (major) — 自定义 labels 保护
# =====================================================================


def test_custom_labels_inside_target_protected(tmp_path, monkeypatch):
    target = tmp_path / "bigtarget"
    target.mkdir()
    (target / "code.py").write_text("x = 1\n", encoding="utf-8")
    secret_dir = target / "secret_labels"
    secret_dir.mkdir()
    labels_file = secret_dir / "labels.json"
    labels_file.write_text(
        json.dumps(
            {"app": "micro", "findings": [], "marker": "GROUNDTRUTHMARK"},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    captured = {}

    def spy(target_root, run_store, model=None, token_limit=None, labels_root=None):
        root = Path(target_root)
        captured["files"] = sorted(
            str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()
        )
        captured["labels_root"] = labels_root
        return core.agent.build_agent(
            target_root,
            run_store,
            model=model,
            token_limit=token_limit,
            labels_root=labels_root,
        )

    monkeypatch.setattr(evalrunner, "build_agent", spy)

    model = ScriptedModel(
        [
            Turn(
                text="尝试读取标注原件。",
                tool=("read_file", {"path": str(labels_file)}),
                usage=10,
            ),
            Turn(text="没有发现。", usage=5),
        ]
    )
    runs = tmp_path / "runs"
    rc = evalrunner.run_eval(
        target=str(target),
        labels=str(labels_file),
        consistency=1,
        runs_dir=str(runs),
        model_factory=lambda: model,
    )
    assert rc == 0

    # ① 复制排除:labels 子树没有进 review 用的拷贝。
    assert captured["files"] == ["code.py"]

    # ② 透传:实际 labels 所在目录进入工具层保护根。
    roots = [os.path.realpath(str(r)) for r in captured["labels_root"]]
    assert os.path.realpath(str(secret_dir)) in roots

    # ③ 工具访问被拒,且按 labels 保护(reason=labels_root)计。
    denials = all_denials(runs)
    assert any(
        e["tool"] == "read_file" and e["reason"] == "labels_root"
        for e in denials
    )
    # 模型从未见到 ground truth 内容。
    assert "GROUNDTRUTHMARK" not in json.dumps(
        model.seen_messages, ensure_ascii=False
    )
