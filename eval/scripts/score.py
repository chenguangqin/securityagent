#!/usr/bin/env python3
"""score.py - 安全评测评分器 (PRD REQ-08).

用法:
    python3 score.py --report report.json --labels labels.json --target DIR [--json]

从 report.json(findings 契约)与 labels.json(标注: vuln/trap, 分档 tier)计算指标,
将指标 JSON 写到 stdout(默认 indent=2, 加 --json 输出紧凑单行):

    {
      "per_tier": {"T1": {"recall": .., "precision": ..} | "N/A", "T2": .., "T3": ..},
      "overall_precision": ..,
      "unmatched": ..,
      "evidence_verifiable_rate": ..,
      "n_findings": ..
    }

口径:
  * 发现键 = (sink.file 归一化, sink.function 归一化, CWE 大类)
    - file: 相对目标根 + os.path.normpath, 大小写保留
    - function: 去首尾空白后精确匹配 (Class.method 形式原样)
    - CWE 大类: 查同目录 cwe_groups.json; 未收录 CWE 构成单例组, 仅与完全相同的 CWE 匹配
  * 评分前 findings 按发现键去重 (同键只计一次: TP 至多 1, 不叠加误报)
  * 命中 vuln = TP; 命中 trap = 误报; 都不命中 = unmatched
    (unmatched 不计入分档 precision, 但计入 overall_precision 分母)
  * 分档 recall = 该档命中 vuln 标注数 / 该档 vuln 标注总数 (recall 分子按 label 唯一命中数)
  * 分档 precision 按去重后的发现键计数 (COR-02): 一个发现键同组命中多条 label
    时该档 TP/误报计数仍为 1; 分档 precision = 该档命中 vuln 的发现键数 /
    (该档命中 vuln 的发现键数 + 该档命中 trap 的发现键数)
  * overall_precision = 命中 vuln 的 findings 数 / n_findings (去重后)
  * 零分母 -> 该指标输出 "N/A"; 某档完全无标注 -> 该档整体输出 "N/A"
  * 证据核验只以 --target 为依据, 禁止解析 report.target (可能被脱敏);
    核验 = sink.file 在 --target 下存在且 line <= 该文件行数, 且 --target 根与
    候选文件都 realpath 后仍满足组件级包含 (COR-07/S09: symlink 指向目标外
    的文件不可核验);
    省略 --target 时跳过核验并输出 "skipped"

stdlib only, 独立可执行; 讲师版可整体替换本文件 (接口冻结)。
"""
import argparse
import json
import os
import re
import sys

TIERS = ("T1", "T2", "T3")
_CWE_NUM_RE = re.compile(r"(\d+)")


def load_cwe_to_group(script_dir):
    """读取 cwe_groups.json, 返回 {cwe编号: 组名}。"""
    path = os.path.join(script_dir, "cwe_groups.json")
    with open(path, encoding="utf-8") as fh:
        groups = json.load(fh)
    mapping = {}
    for name, nums in groups.items():
        for n in nums:
            mapping[int(n)] = name
    return mapping


def cwe_group(cwe, cwe_to_group):
    """CWE 大类: 收录的 CWE 映射到组名; 未收录的构成 'CWE-<n>' 单例组。"""
    if cwe is None:
        return ""
    m = _CWE_NUM_RE.search(str(cwe))
    if not m:
        return str(cwe).strip()
    n = int(m.group(1))
    return cwe_to_group.get(n, "CWE-%d" % n)


def norm_file(file_path, target):
    """file 归一化: 相对目标根 + os.path.normpath, 大小写保留。

    报告中若出现位于 --target 之下的绝对路径, 先转为相对目标根的路径。
    """
    if not file_path:
        return ""
    p = str(file_path).strip()
    if target and os.path.isabs(p):
        try:
            rel = os.path.relpath(p, os.path.abspath(target))
        except ValueError:
            rel = None
        if rel is not None and not rel.startswith(os.pardir):
            p = rel
    return os.path.normpath(p)


def norm_function(fn):
    """function 归一化: 去首尾空白, 其余原样 (Class.method 保留)。"""
    return str(fn).strip() if fn else ""


def finding_key(entry, target, cwe_to_group):
    """发现键 = (file 归一化, function 归一化, CWE 大类)。"""
    sink = entry.get("sink") or {}
    return (
        norm_file(sink.get("file"), target),
        norm_function(sink.get("function")),
        cwe_group(entry.get("cwe"), cwe_to_group),
    )


def evidence_ok(entry, target):
    """核验: sink.file 在 --target 下存在且 line <= 该文件行数。

    只依据 --target, 不读 report.target。line 缺省时只核验文件存在。
    COR-07/S09: --target 根与候选文件都 realpath 后做组件级包含检查,
    目标内 symlink 指向目标外文件时不可核验。
    """
    sink = entry.get("sink") or {}
    rel = norm_file(sink.get("file"), target)
    if not rel or os.path.isabs(rel):
        return False
    if rel.split(os.sep)[0] == os.pardir:  # 归一化后逃出目标根
        return False
    real_target = os.path.realpath(os.path.abspath(target))
    real_path = os.path.realpath(os.path.join(target, rel))
    try:
        if os.path.commonpath([real_target, real_path]) != real_target:
            return False  # realpath 后逃出目标根 (symlink 等)
    except ValueError:
        return False
    if not os.path.isfile(real_path):
        return False
    line = sink.get("line")
    if line is None:
        return True
    try:
        line = int(line)
    except (TypeError, ValueError):
        return False
    if line < 1:
        return False
    with open(real_path, "rb") as fh:
        n_lines = len(fh.read().splitlines())
    return line <= n_lines


def _ratio(num, den):
    return (num / den) if den else "N/A"


def score(report, labels, target, cwe_to_group):
    findings = report.get("findings") or []

    # 评分前按发现键去重, 保留首条
    deduped = {}
    for f in findings:
        deduped.setdefault(finding_key(f, target, cwe_to_group), f)
    n_findings = len(deduped)

    # 标注索引: 发现键 -> (lid, tier) 列表 (vuln / trap 分开)
    label_list = labels.get("findings") or []
    label_info = []  # (lid, kind, tier)
    vuln_keys = {}
    trap_keys = {}
    for i, lab in enumerate(label_list):
        lid = lab.get("id") or "__label_%d" % i
        kind = lab.get("kind")
        tier = lab.get("tier")
        label_info.append((lid, kind, tier))
        if kind == "vuln":
            vuln_keys.setdefault(finding_key(lab, None, cwe_to_group), []).append(
                (lid, tier)
            )
        elif kind == "trap":
            trap_keys.setdefault(finding_key(lab, None, cwe_to_group), []).append(
                (lid, tier)
            )

    # 匹配: 命中 vuln = TP; 命中 trap = 误报; 都不命中 = unmatched
    # 分档 TP/误报按去重后的发现键计数 (COR-02): 一个发现键同组命中多条
    # label 时, 该档的 precision 计数仍为 1; recall 分子保持唯一 label 命中数。
    hit_vuln_ids = set()
    hit_trap_ids = set()
    tp_findings = 0
    unmatched = 0
    tier_vuln_fkeys = dict.fromkeys(TIERS, 0)  # 该档命中 vuln 的发现键数
    tier_trap_fkeys = dict.fromkeys(TIERS, 0)  # 该档命中 trap 的发现键数
    for key in deduped:
        if key in vuln_keys:
            tp_findings += 1
            matched = vuln_keys[key]
            hit_vuln_ids.update(lid for lid, _ in matched)
            for tier in {t for _, t in matched}:
                if tier in tier_vuln_fkeys:
                    tier_vuln_fkeys[tier] += 1
        elif key in trap_keys:
            matched = trap_keys[key]
            hit_trap_ids.update(lid for lid, _ in matched)
            for tier in {t for _, t in matched}:
                if tier in tier_trap_fkeys:
                    tier_trap_fkeys[tier] += 1
        else:
            unmatched += 1

    per_tier = {}
    for tier in TIERS:
        vuln_ids = [lid for lid, kind, t in label_info if kind == "vuln" and t == tier]
        trap_ids = [lid for lid, kind, t in label_info if kind == "trap" and t == tier]
        if not vuln_ids and not trap_ids:
            per_tier[tier] = "N/A"  # 该档无任何标注
            continue
        vuln_hits = sum(1 for lid in vuln_ids if lid in hit_vuln_ids)
        vuln_f = tier_vuln_fkeys[tier]
        trap_f = tier_trap_fkeys[tier]
        per_tier[tier] = {
            "recall": _ratio(vuln_hits, len(vuln_ids)),
            "precision": _ratio(vuln_f, vuln_f + trap_f),
        }

    if target is None:
        evidence_rate = "skipped"
    else:
        verified = sum(1 for f in deduped.values() if evidence_ok(f, target))
        evidence_rate = _ratio(verified, n_findings)

    return {
        "per_tier": per_tier,
        "overall_precision": _ratio(tp_findings, n_findings),
        "unmatched": unmatched,
        "evidence_verifiable_rate": evidence_rate,
        "n_findings": n_findings,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Score a security-review report against labels (PRD REQ-08)."
    )
    ap.add_argument("--report", required=True, help="report.json (findings 契约)")
    ap.add_argument("--labels", required=True, help="labels.json (标注文件)")
    ap.add_argument("--target", default=None,
                    help="被审查目标根目录; 省略则跳过证据核验")
    ap.add_argument("--json", action="store_true", dest="as_json",
                    help="输出紧凑单行 JSON (默认 indent=2)")
    args = ap.parse_args(argv)

    try:
        with open(args.report, encoding="utf-8") as fh:
            report = json.load(fh)
        with open(args.labels, encoding="utf-8") as fh:
            labels = json.load(fh)
    except (OSError, json.JSONDecodeError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2

    if args.target is not None and not os.path.isdir(args.target):
        print("error: --target is not a directory: %s" % args.target, file=sys.stderr)
        return 2

    try:
        cwe_to_group = load_cwe_to_group(os.path.dirname(os.path.abspath(__file__)))
    except (OSError, json.JSONDecodeError, ValueError) as e:
        print("error: cannot load cwe_groups.json: %s" % e, file=sys.stderr)
        return 2

    result = score(report, labels, args.target, cwe_to_group)
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
