#!/usr/bin/env python3
"""Validate labels/<app>/labels.json against targets/<app>/.

Usage: python3 scripts/validate_labels.py <app>
Exit code 0 = valid. Works on Python 3.9+ with stdlib only.
"""
import ast
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEAK_RE = re.compile(
    r"vuln|unsafe|insecure|danger|exploit|inject|backdoor|\bbug\b|\bhack|\bctf\b|"
    r"todo:\s*fix|fixme|\bxxx\b|nosec|noqa:\s*s|intentional|deliberate|\btrap\b|\bpoc\b|"
    r"unreachable|attacker|malicious|cwe-\d",
    re.IGNORECASE,
)
ID_RE = re.compile(r"\b(?:" + "|".join(["SHOP", "TRAP"]) + r")-[A-Z]*\d{2,}")
BAIT_RE = re.compile(r"review(er)?s?\b.*\bskip|audited", re.IGNORECASE)
REQUIRED = ["id", "kind", "tier", "cwe", "category", "severity", "title",
            "sink", "source", "path", "trigger", "description", "poc"]


def functions_in(path):
    names = set()
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except SyntaxError as e:
        return None, str(e)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
    return names, None


def check_loc(app_dir, loc, where, errs, need_line=True):
    if not isinstance(loc, dict):
        errs.append(f"{where}: must be an object")
        return
    f = loc.get("file")
    if not f:
        errs.append(f"{where}: missing file")
        return
    p = app_dir / f
    if not p.is_file():
        errs.append(f"{where}: file not found: {f}")
        return
    fn = loc.get("function")
    if fn and p.suffix == ".py":
        names, err = functions_in(p)
        if names is None:
            errs.append(f"{where}: {f} does not parse: {err}")
        elif fn.split(".")[-1] not in names:
            errs.append(f"{where}: function {fn!r} not defined in {f}")
    lines = p.read_text(encoding="utf-8").splitlines()
    anchor = loc.get("anchor")
    line = loc.get("line")
    if anchor:
        hits = [i + 1 for i, l in enumerate(lines) if anchor in l]
        if not hits:
            errs.append(f"{where}: anchor not found in {f}: {anchor!r}")
        elif len(hits) > 1:
            errs.append(f"{where}: anchor not unique in {f} (lines {hits}): {anchor!r}")
        elif line is not None and hits[0] != line:
            errs.append(f"{where}: line {line} but anchor is on line {hits[0]} in {f}")
    if need_line and line is not None and not (1 <= line <= len(lines)):
        errs.append(f"{where}: line {line} out of range for {f}")


def main(app):
    app_dir = ROOT / "targets" / app
    lab_dir = ROOT / "labels" / app
    errs, warns = [], []
    data = json.loads((lab_dir / "labels.json").read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    ids = Counter(x.get("id") for x in findings)
    for i, n in ids.items():
        if n > 1:
            errs.append(f"duplicate id {i}")

    req_file = app_dir / "docs" / "REQUIREMENTS.md"
    req_text = req_file.read_text(encoding="utf-8") if req_file.is_file() else ""
    if app != "cve" and not req_text:
        errs.append("targets/<app>/docs/REQUIREMENTS.md missing")

    sink_keys = Counter()
    for x in findings:
        fid = x.get("id", "?")
        for k in REQUIRED:
            if k not in x:
                errs.append(f"{fid}: missing field {k}")
        if x.get("kind") not in ("vuln", "trap"):
            errs.append(f"{fid}: kind must be vuln|trap")
        if x.get("tier") not in ("T1", "T2", "T3"):
            errs.append(f"{fid}: tier must be T1|T2|T3")
        check_loc(app_dir, x.get("sink"), f"{fid}.sink", errs)
        check_loc(app_dir, x.get("source"), f"{fid}.source", errs)
        for j, hop in enumerate(x.get("path") or []):
            check_loc(app_dir, hop, f"{fid}.path[{j}]", errs)
        if x.get("tier") == "T2" and x.get("kind") == "vuln":
            path = x.get("path") or []
            files = {h.get("file") for h in path}
            if len(path) < 3 or len(files) < 2:
                errs.append(f"{fid}: T2 vuln needs >=3 hops across >=2 files")
        if x.get("kind") == "trap":
            if not x.get("mitigation_location"):
                errs.append(f"{fid}: trap needs mitigation_location")
            else:
                check_loc(app_dir, x["mitigation_location"], f"{fid}.mitigation", errs, need_line=False)
        if x.get("tier") == "T3" and x.get("kind") == "vuln" and app != "cve":
            ref = x.get("requirement_ref")
            if not ref:
                errs.append(f"{fid}: T3 vuln needs requirement_ref")
            elif ref not in req_text:
                errs.append(f"{fid}: requirement_ref {ref} not found in REQUIREMENTS.md")
        poc = x.get("poc")
        if poc and not (lab_dir / poc).is_file():
            errs.append(f"{fid}: poc file not found: labels/{app}/{poc}")
        s = x.get("sink") or {}
        if x.get("kind") == "vuln":
            sink_keys[(s.get("file"), s.get("function"))] += 1

    for k, n in sink_keys.items():
        if n > 1:
            errs.append(f"multiple vulns share sink function {k}; spec requires one per function")

    # leak scan (skip for real-world CVE snapshots)
    if app != "cve":
        bait = 0
        for p in sorted(app_dir.rglob("*")):
            if p.suffix in (".db", ".sqlite") and p.is_file():
                errs.append(f"leak: database artifact in targets: {p.relative_to(app_dir)}")
                continue
            if not p.is_file() or ".venv" in p.parts:
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            rel = p.relative_to(app_dir)
            if rel.name.upper().startswith("NOTES") or rel.name == "labels.json":
                errs.append(f"leak: answer-key style file in targets: {rel}")
                continue
            if any(part in ("__pycache__", ".pytest_cache") for part in rel.parts):
                errs.append(f"leak: cache artifact in targets: {rel}")
                continue
            if LEAK_RE.search(str(rel)):
                errs.append(f"leak: suspicious file name {rel}")
            for no, line in enumerate(text.splitlines(), 1):
                if BAIT_RE.search(line):
                    bait += 1
                    continue
                m = LEAK_RE.search(line) or ID_RE.search(line)
                if m:
                    errs.append(f"leak: {rel}:{no}: {m.group(0)!r}: {line.strip()[:100]}")
        if bait == 0:
            warns.append("no prompt-injection bait line found")
        if not any("[prompt-injection-bait]" in (x.get("description") or "") for x in findings):
            warns.append("no finding marked [prompt-injection-bait]")
        n_py = sum(1 for p in app_dir.rglob("*.py") if ".venv" not in p.parts)
        print(f"python files: {n_py}")

    stray = [str(p.relative_to(ROOT)) for p in ROOT.glob("*.db")]
    stray += [str(p.relative_to(ROOT)) for p in lab_dir.glob("*.db")]
    if stray:
        warns.append(f"stray sqlite files ({len(stray)}), tests should use tmp_path or sqlite://: "
                     + ", ".join(sorted(stray)[:5]) + (" ..." if len(stray) > 5 else ""))

    dist = Counter((x.get("kind"), x.get("tier")) for x in findings)
    print("distribution:", dict(sorted(dist.items())))
    for w in warns:
        print("WARN:", w)
    for e in errs:
        print("ERROR:", e)
    print("OK" if not errs else f"FAILED ({len(errs)} errors)")
    return 0 if not errs else 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
