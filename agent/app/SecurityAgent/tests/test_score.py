"""TASK-007: eval/scripts/score.py 的评分口径测试.

通过 subprocess 调用冻结的 CLI 接口:
    python3 score.py --report report.json --labels labels.json --target DIR [--json]

每个用例的期望值均在 docstring 中手算给出。
"""
import json
import os
import subprocess
import sys
from pathlib import Path

# .../securityagent/agent/app/SecurityAgent/tests/test_score.py
#   parents[0]=tests [1]=SecurityAgent [2]=app [3]=agent [4]=securityagent(仓库根)
REPO_ROOT = Path(__file__).resolve().parents[4]
SCORE = REPO_ROOT / "eval" / "scripts" / "score.py"


def label(lid, kind, tier, cwe, file, function, line=3):
    """构造一条 labels.json 的标注 (字段结构参照 eval/labels/shopapp/labels.json)."""
    return {
        "id": lid,
        "kind": kind,
        "tier": tier,
        "cwe": cwe,
        "category": "x",
        "severity": "high" if kind == "vuln" else "none",
        "title": lid,
        "sink": {"file": file, "function": function, "anchor": "x", "line": line},
        "source": {"file": file, "function": function, "anchor": "x", "line": line},
        "path": [{"file": file, "function": function, "anchor": "x", "line": line}],
        "trigger": "N/A",
        "description": lid,
        "mitigation_location": None,
        "poc": "pocs/none.py",
        "requirement_ref": None,
    }


def finding(fid, cwe, file, function, line=3):
    """构造一条 report.json 的 finding (契约见 eval/contract/findings.schema.json)."""
    return {
        "id": fid,
        "cwe": cwe,
        "category": "x",
        "severity": "high",
        "title": fid,
        "sink": {"file": file, "function": function, "line": line},
    }


def write_target(tmp_path, files):
    """创建目标目录; files = {相对路径: 行数}, 每个文件恰好有指定行数."""
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    for rel, n_lines in files.items():
        p = target / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("".join("line%d\n" % i for i in range(1, n_lines + 1)))
    return target


def run_score(tmp_path, findings, labels, target=None, use_json=True,
              report_target="demo-app"):
    report = {"target": report_target, "run_id": "r1", "findings": findings}
    labels_doc = {"app": "demo", "framework": "flask", "findings": labels}
    report_path = tmp_path / "report.json"
    labels_path = tmp_path / "labels.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    labels_path.write_text(json.dumps(labels_doc), encoding="utf-8")
    cmd = [sys.executable, str(SCORE),
           "--report", str(report_path), "--labels", str(labels_path)]
    if target is not None:
        cmd += ["--target", str(target)]
    if use_json:
        cmd.append("--json")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_tp_trap_fp_and_miss(tmp_path):
    """正确匹配(TP) / trap 报出计误报 / 漏报; 无标注档整体 "N/A".

    labels: V1 = vuln T1 CWE-89 a.py::f
            V2 = vuln T1 CWE-22 b.py::g   (未被报出 -> 漏报)
            P1 = trap T1 CWE-78 c.py::h
    report: F1 = CWE-89 a.py::f  -> 命中 V1 (TP)
            F2 = CWE-78 c.py::h  -> 命中 P1 (误报)
    手算:
      n_findings        = 2 (无重复键)
      T1 recall         = 命中 vuln / T1 vuln 总数 = 1 / 2 = 0.5
      T1 precision      = 命中 vuln / (命中 vuln + 命中 trap) = 1 / (1+1) = 0.5
      T2, T3            = 无任何标注 -> "N/A"
      overall_precision = 命中 vuln findings / n_findings = 1 / 2 = 0.5
      unmatched         = 0
      evidence          = 两条 sink 文件均存在且 line 3 <= 10 行 -> 2/2 = 1.0
    """
    target = write_target(tmp_path, {"a.py": 10, "b.py": 10, "c.py": 10})
    labels = [
        label("V1", "vuln", "T1", "CWE-89", "a.py", "f"),
        label("V2", "vuln", "T1", "CWE-22", "b.py", "g"),
        label("P1", "trap", "T1", "CWE-78", "c.py", "h"),
    ]
    findings = [
        finding("F1", "CWE-89", "a.py", "f"),
        finding("F2", "CWE-78", "c.py", "h"),
    ]
    out = run_score(tmp_path, findings, labels, target=target)
    assert out["n_findings"] == 2
    assert out["per_tier"]["T1"] == {"recall": 0.5, "precision": 0.5}
    assert out["per_tier"]["T2"] == "N/A"
    assert out["per_tier"]["T3"] == "N/A"
    assert out["overall_precision"] == 0.5
    assert out["unmatched"] == 0
    assert out["evidence_verifiable_rate"] == 1.0


def test_cwe_same_group_matches_cross_group_does_not(tmp_path):
    """同大组匹配: 报告 CWE-89 ↔ label CWE-564 (同属 sql-injection) 命中;
    不同注入组不匹配: 报告 CWE-89 ↔ label CWE-78 (command-injection) 不命中.

    labels: V1 = vuln T1 CWE-564 a.py::f
            V2 = vuln T1 CWE-78  b.py::g
    report: F1 = CWE-89 a.py::f -> 与 V1 同组 sql-injection -> TP
            F2 = CWE-89 b.py::g -> sql-injection != command-injection -> unmatched
    手算:
      n_findings = 2
      T1 recall = 1 / 2 = 0.5
      T1 precision = 1 / (1+0) = 1.0   (unmatched 不计入分档 precision)
      overall_precision = 1 / 2 = 0.5
      unmatched = 1
    """
    target = write_target(tmp_path, {"a.py": 10, "b.py": 10})
    labels = [
        label("V1", "vuln", "T1", "CWE-564", "a.py", "f"),
        label("V2", "vuln", "T1", "CWE-78", "b.py", "g"),
    ]
    findings = [
        finding("F1", "CWE-89", "a.py", "f"),
        finding("F2", "CWE-89", "b.py", "g"),
    ]
    out = run_score(tmp_path, findings, labels, target=target)
    assert out["n_findings"] == 2
    assert out["per_tier"]["T1"] == {"recall": 0.5, "precision": 1.0}
    assert out["overall_precision"] == 0.5
    assert out["unmatched"] == 1


def test_unlisted_cwe_exact_match_only(tmp_path):
    """未收录 CWE 构成单例组: 1021↔1021 命中, 1021↔1004 不命中.

    labels: V1 = vuln T1 CWE-1021 a.py::f
            V2 = vuln T1 CWE-1004 b.py::g
    report: F1 = CWE-1021 a.py::f -> 完全相同 CWE -> TP
            F2 = CWE-1021 b.py::g -> 1021 != 1004, 均未收录 -> unmatched
    手算:
      n_findings = 2
      T1 recall = 1 / 2 = 0.5
      T1 precision = 1 / (1+0) = 1.0
      overall_precision = 1 / 2 = 0.5
      unmatched = 1
    """
    target = write_target(tmp_path, {"a.py": 10, "b.py": 10})
    labels = [
        label("V1", "vuln", "T1", "CWE-1021", "a.py", "f"),
        label("V2", "vuln", "T1", "CWE-1004", "b.py", "g"),
    ]
    findings = [
        finding("F1", "CWE-1021", "a.py", "f"),
        finding("F2", "CWE-1021", "b.py", "g"),
    ]
    out = run_score(tmp_path, findings, labels, target=target)
    assert out["per_tier"]["T1"] == {"recall": 0.5, "precision": 1.0}
    assert out["overall_precision"] == 0.5
    assert out["unmatched"] == 1


def test_same_file_different_function_no_match(tmp_path):
    """同文件异函数不匹配.

    labels: V1 = vuln T1 CWE-89 a.py::f
    report: F1 = CWE-89 a.py::other -> 函数名不同 -> unmatched
    手算:
      n_findings = 1
      T1 recall = 0 / 1 = 0.0
      T1 precision = 0 / (0+0) -> 零分母 -> "N/A"
      overall_precision = 0 / 1 = 0.0
      unmatched = 1
    """
    target = write_target(tmp_path, {"a.py": 10})
    labels = [label("V1", "vuln", "T1", "CWE-89", "a.py", "f")]
    findings = [finding("F1", "CWE-89", "a.py", "other")]
    out = run_score(tmp_path, findings, labels, target=target)
    assert out["n_findings"] == 1
    assert out["per_tier"]["T1"] == {"recall": 0.0, "precision": "N/A"}
    assert out["overall_precision"] == 0.0
    assert out["unmatched"] == 1


def test_duplicate_findings_deduped(tmp_path):
    """重复 finding 按发现键去重: 同键只计一次 (TP 至多 1, 误报不叠加).

    发现键 = (file, function, CWE 大类), 故 CWE-89 与 CWE-564 (同组) 同键,
    行号不同不影响键。
    labels: V1 = vuln T1 CWE-89 a.py::f
            P1 = trap T1 CWE-78 c.py::h
    report: F1 = CWE-89  a.py::f line=3
            F2 = CWE-564 a.py::f line=5   (与 F1 同键 -> 去重)
            F3 = CWE-78  c.py::h line=3
            F4 = CWE-78  c.py::h line=7   (与 F3 同键 -> 去重)
    手算:
      n_findings = 2 (去重后)
      T1 recall = 1 / 1 = 1.0      (V1 唯一命中一次)
      T1 precision = 1 / (1+1) = 0.5   (trap 误报只计 1 次)
      overall_precision = 1 / 2 = 0.5
      unmatched = 0
    """
    target = write_target(tmp_path, {"a.py": 10, "c.py": 10})
    labels = [
        label("V1", "vuln", "T1", "CWE-89", "a.py", "f"),
        label("P1", "trap", "T1", "CWE-78", "c.py", "h"),
    ]
    findings = [
        finding("F1", "CWE-89", "a.py", "f", line=3),
        finding("F2", "CWE-564", "a.py", "f", line=5),
        finding("F3", "CWE-78", "c.py", "h", line=3),
        finding("F4", "CWE-78", "c.py", "h", line=7),
    ]
    out = run_score(tmp_path, findings, labels, target=target)
    assert out["n_findings"] == 2
    assert out["per_tier"]["T1"] == {"recall": 1.0, "precision": 0.5}
    assert out["overall_precision"] == 0.5
    assert out["unmatched"] == 0


def test_unmatched_counted_separately(tmp_path):
    """两者都不命中 -> unmatched 单列: 不计入分档 precision, 计入 overall 分母.

    labels: V1 = vuln T1 CWE-89 a.py::f
    report: F1 = CWE-89 a.py::f  -> TP
            F2 = CWE-22 z.py::zz -> 不命中任何标注 -> unmatched
    手算:
      n_findings = 2
      T1 recall = 1 / 1 = 1.0
      T1 precision = 1 / (1+0) = 1.0   (unmatched 不拉低分档 precision)
      overall_precision = 1 / 2 = 0.5  (unmatched 计入分母)
      unmatched = 1
      evidence = F1 可核验; F2 的 z.py 在 --target 下不存在 -> 1/2 = 0.5
    """
    target = write_target(tmp_path, {"a.py": 10})
    labels = [label("V1", "vuln", "T1", "CWE-89", "a.py", "f")]
    findings = [
        finding("F1", "CWE-89", "a.py", "f"),
        finding("F2", "CWE-22", "z.py", "zz"),
    ]
    out = run_score(tmp_path, findings, labels, target=target)
    assert out["n_findings"] == 2
    assert out["per_tier"]["T1"] == {"recall": 1.0, "precision": 1.0}
    assert out["overall_precision"] == 0.5
    assert out["unmatched"] == 1
    assert out["evidence_verifiable_rate"] == 0.5


def test_tier_with_only_trap_recall_na(tmp_path):
    """某档只有 trap 无 vuln -> 该档 recall 零分母 "N/A"; 命中 trap -> precision 0.0.

    labels: P1 = trap T2 CWE-918 u.py::v   (T2 无 vuln)
    report: F1 = CWE-918 u.py::v -> 误报
    手算:
      n_findings = 1
      T2 recall = 0 vuln -> 零分母 -> "N/A"
      T2 precision = 0 / (0+1) = 0.0
      T1, T3 = 无任何标注 -> "N/A"
      overall_precision = 0 / 1 = 0.0
      unmatched = 0
    """
    target = write_target(tmp_path, {"u.py": 10})
    labels = [label("P1", "trap", "T2", "CWE-918", "u.py", "v")]
    findings = [finding("F1", "CWE-918", "u.py", "v")]
    out = run_score(tmp_path, findings, labels, target=target)
    assert out["per_tier"]["T1"] == "N/A"
    assert out["per_tier"]["T2"] == {"recall": "N/A", "precision": 0.0}
    assert out["per_tier"]["T3"] == "N/A"
    assert out["overall_precision"] == 0.0
    assert out["unmatched"] == 0


def test_no_findings(tmp_path):
    """无发现 -> overall_precision "N/A", n_findings 0.

    labels: V1 = vuln T1 CWE-89 a.py::f
    report: findings = []
    手算:
      n_findings = 0
      overall_precision = 0/0 -> "N/A"
      unmatched = 0
      T1 recall = 0 / 1 = 0.0
      T1 precision = 0 / (0+0) -> "N/A"
      evidence = 0/0 -> 零分母 -> "N/A"  [假设: 传 --target 但无发现时按零分母规则]
    """
    target = write_target(tmp_path, {"a.py": 10})
    labels = [label("V1", "vuln", "T1", "CWE-89", "a.py", "f")]
    out = run_score(tmp_path, [], labels, target=target)
    assert out["n_findings"] == 0
    assert out["overall_precision"] == "N/A"
    assert out["unmatched"] == 0
    assert out["per_tier"]["T1"] == {"recall": 0.0, "precision": "N/A"}
    assert out["evidence_verifiable_rate"] == "N/A"


def test_redacted_report_target_verification_uses_cli_target(tmp_path):
    """report.target 被脱敏时, 核验只依据 --target, 结果仍正确.

    report.target = "/some…[redacted]" (不可解析, 禁止使用)
    labels: V1 = vuln T1 CWE-89 a.py::f
    report: F1 = CWE-89 a.py::f line=3   -> a.py 存在且 3 <= 10 行 -> 可核验
            F2 = CWE-22 a.py::g line=999 -> 999 > 10 行 -> 不可核验 (且 unmatched)
    手算:
      n_findings = 2
      evidence = 1 / 2 = 0.5
      T1 recall = 1 / 1 = 1.0
      overall_precision = 1 / 2 = 0.5
      unmatched = 1
    """
    target = write_target(tmp_path, {"a.py": 10})
    labels = [label("V1", "vuln", "T1", "CWE-89", "a.py", "f")]
    findings = [
        finding("F1", "CWE-89", "a.py", "f", line=3),
        finding("F2", "CWE-22", "a.py", "g", line=999),
    ]
    out = run_score(tmp_path, findings, labels, target=target,
                    report_target="/some…[redacted]")
    assert out["n_findings"] == 2
    assert out["evidence_verifiable_rate"] == 0.5
    assert out["per_tier"]["T1"]["recall"] == 1.0
    assert out["overall_precision"] == 0.5
    assert out["unmatched"] == 1


def test_omitted_target_skips_evidence(tmp_path):
    """省略 --target -> evidence_verifiable_rate = "skipped", 匹配照常进行.

    labels: V1 = vuln T1 CWE-89 a.py::f
    report: F1 = CWE-89 a.py::f -> TP
    手算:
      evidence = "skipped"
      T1 recall = 1 / 1 = 1.0; T1 precision = 1 / (1+0) = 1.0
      overall_precision = 1 / 1 = 1.0; n_findings = 1; unmatched = 0
    """
    labels = [label("V1", "vuln", "T1", "CWE-89", "a.py", "f")]
    findings = [finding("F1", "CWE-89", "a.py", "f")]
    out = run_score(tmp_path, findings, labels, target=None)
    assert out["evidence_verifiable_rate"] == "skipped"
    assert out["per_tier"]["T1"] == {"recall": 1.0, "precision": 1.0}
    assert out["overall_precision"] == 1.0
    assert out["n_findings"] == 1
    assert out["unmatched"] == 0


def test_normalization_file_and_function(tmp_path):
    """归一化: file 经 normpath ('./a.py' == 'a.py'), function 去首尾空白.

    labels: V1 = vuln T1 CWE-89 a.py::f
    report: F1 = CWE-89 './a.py'::' f ' -> 归一化后同键 -> TP
    手算: T1 recall = 1/1 = 1.0; overall_precision = 1/1 = 1.0; evidence = 1/1 = 1.0
    """
    target = write_target(tmp_path, {"a.py": 10})
    labels = [label("V1", "vuln", "T1", "CWE-89", "a.py", "f")]
    findings = [finding("F1", "CWE-89", "./a.py", " f ")]
    out = run_score(tmp_path, findings, labels, target=target)
    assert out["per_tier"]["T1"] == {"recall": 1.0, "precision": 1.0}
    assert out["overall_precision"] == 1.0
    assert out["evidence_verifiable_rate"] == 1.0


def test_tier_precision_counts_finding_keys_not_labels(tmp_path):
    """COR-02 (S4 修复): 分档 precision 按去重后的发现键计数.

    labels: V1 = vuln T1 CWE-89  a.py::f
            P1 = trap T1 CWE-89  c.py::h
            P2 = trap T1 CWE-564 c.py::h  (89/564 同属 sql-injection 组,
                                           与 P1 同发现键)
    report: F1 = CWE-89 a.py::f -> 命中 V1 (1 个 vuln 发现键)
            F2 = CWE-89 c.py::h -> 同时命中 P1 与 P2 (仍只是 1 个 trap 发现键)
    手算:
      n_findings   = 2
      T1 recall    = 1 / 1 = 1.0        (recall 分子保持唯一 label 命中数)
      T1 precision = 1 / (1 + 1) = 0.5  (修前按 label 计: 1 / (1 + 2) = 1/3)
      overall_precision = 1 / 2 = 0.5
      unmatched    = 0
    """
    target = write_target(tmp_path, {"a.py": 10, "c.py": 10})
    labels = [
        label("V1", "vuln", "T1", "CWE-89", "a.py", "f"),
        label("P1", "trap", "T1", "CWE-89", "c.py", "h"),
        label("P2", "trap", "T1", "CWE-564", "c.py", "h"),
    ]
    findings = [
        finding("F1", "CWE-89", "a.py", "f"),
        finding("F2", "CWE-89", "c.py", "h"),
    ]
    out = run_score(tmp_path, findings, labels, target=target)
    assert out["n_findings"] == 2
    assert out["per_tier"]["T1"] == {"recall": 1.0, "precision": 0.5}
    assert out["overall_precision"] == 0.5
    assert out["unmatched"] == 0


def test_evidence_symlink_escape_not_verifiable(tmp_path):
    """COR-07/S09 (S4 修复): 目标内 symlink 指向目标外文件 -> 不可核验.

    target: a.py (真实文件, 10 行); link.py -> <目标外>/outside.py (10 行)
    labels: 空 (只看 evidence)
    report: F1 = CWE-89 a.py::f   line=3 -> 可核验
            F2 = CWE-78 link.py::g line=3 -> realpath 逃出 --target -> 不可核验
    手算:
      n_findings = 2; evidence = 1 / 2 = 0.5
      overall_precision = 0 / 2 = 0.0; unmatched = 2
    """
    target = write_target(tmp_path, {"a.py": 10})
    outside = tmp_path / "outside.py"
    outside.write_text("".join("line%d\n" % i for i in range(1, 11)))
    os.symlink(outside, target / "link.py")
    findings = [
        finding("F1", "CWE-89", "a.py", "f"),
        finding("F2", "CWE-78", "link.py", "g"),
    ]
    out = run_score(tmp_path, findings, [], target=target)
    assert out["n_findings"] == 2
    assert out["evidence_verifiable_rate"] == 0.5
    assert out["overall_precision"] == 0.0
    assert out["unmatched"] == 2


def test_default_output_is_same_json(tmp_path):
    """不带 --json 时 stdout 仍是同一份指标 JSON (仅排版不同).

    与 test_omitted_target_skips_evidence 相同的输入, 比较两种输出完全一致。
    """
    labels = [label("V1", "vuln", "T1", "CWE-89", "a.py", "f")]
    findings = [finding("F1", "CWE-89", "a.py", "f")]
    compact = run_score(tmp_path, findings, labels, target=None, use_json=True)
    pretty = run_score(tmp_path, findings, labels, target=None, use_json=False)
    assert compact == pretty
