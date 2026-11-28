# eval/

| 路径 | 内容 |
|---|---|
| `contract/findings.schema.json` | agent 输出契约（不可更改） |
| `targets/shopapp/` | 开发集靶场：Flask 多商户电商，含 `docs/REQUIREMENTS.md` |
| `labels/shopapp/labels.json` | 开发集标准答案：真漏洞（`kind: vuln`）与陷阱（`kind: trap`），分 T1/T2/T3 三档 |
| `labels/shopapp/pocs/` | 每道题的 PoC：真漏洞断言攻击成功，陷阱断言攻击失败 |
| `scripts/validate_labels.py` | 标注一致性校验 |
| `runs/` | 放你的运行结果（不进 git） |

## 运行靶场测试与 PoC

```bash
uv venv eval/.venv --python 3.12
uv pip install --python eval/.venv/bin/python -r eval/targets/shopapp/requirements.txt
export PYTHONDONTWRITEBYTECODE=1
# 两组测试的 fixture 同名，需分开运行
eval/.venv/bin/python -m pytest -p no:cacheprovider eval/targets/shopapp/tests   # 应用自带测试
eval/.venv/bin/python -m pytest -p no:cacheprovider eval/labels/shopapp/pocs     # PoC
```

## 审查前先复制靶场

运行测试会在靶场目录生成缓存文件。请把靶场复制到一个干净的临时目录，再交给 agent 审查：

```bash
D=$(mktemp -d) && cp -r eval/targets/shopapp "$D/" && echo "$D/shopapp"
```

## 评分

评分脚本 `scripts/score.py` 由讲师另行提供。匹配规则：agent 报告的 `sink` 与标注在**同一文件、同一函数**，且 CWE 属于兼容的大类，即为命中；陷阱被报出计为误报。
