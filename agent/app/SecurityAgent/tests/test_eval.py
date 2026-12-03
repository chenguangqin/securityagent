"""Tests for the eval runner and the CLI ``eval`` subcommand (TASK-008).

All tests drive :func:`core.cli.main` (or :func:`core.evalrunner.run_eval`
directly) with scripted stand-in models injected via ``model_factory`` — zero
real model calls. Targets are tiny tmp directories (shared ``tmp_target``
fixture) and labels are hand-written micro labels.json files. Covered:

- ACC-13: pairwise Jaccard over deduped finding keys with hand-computed
  values ({A,B} x {B,C} -> 1/3, key equality across ids/titles and across
  CWEs of the same group), plus the empty-set rules (both empty = 1,
  single empty = 0) both e2e and on the ``jaccard`` function;
- macro-average aggregate: two successful runs with T1 precision 1/1 and 1/9
  -> aggregate 5/9 = 0.5555… (NOT pooled 2/10 = 0.2); per-metric N/A skipping
  with ``n_contributing``; an all-N/A tier stays "N/A";
- ACC-14: N=2 with one failing run -> metrics only count the successful run,
  per_run_status records the failure; N=2 all failing -> exit 1 and no
  metrics.json anywhere;
- anti-laundering (INV-4, design §5): --target pointing at the labels root or
  a descendant -> exit 2 before anything is created or copied;
- ACC-07 (eval part): two consecutive evals keep all artifacts intact;
- copy審查: the reviews run over a temp copy of the target (never the
  original), the original tree is byte-identical afterwards, and a labels
  subtree physically inside the target is excluded from the copy.
"""

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from strands.models import Model

from core import cli, evalrunner
from core.agent import build_agent as real_build_agent
from core.tools import DEFAULT_LABELS_ROOT


# --------------------------------------------------------------------- helpers


def make_finding(
    fid,
    *,
    cwe="CWE-89",
    category="sql-injection",
    file="app.py",
    function="run",
    line=1,
    title=None,
    severity="high",
):
    """A finding dict with every required field of findings.schema.json."""
    return {
        "id": fid,
        "cwe": cwe,
        "category": category,
        "severity": severity,
        "title": title or f"finding {fid}",
        "sink": {"file": file, "function": function, "line": line},
    }


def finding_blocks(*objs) -> str:
    return "\n".join(
        "```finding\n" + json.dumps(o, ensure_ascii=False) + "\n```" for o in objs
    )


def write_labels(path: Path, findings) -> Path:
    path.write_text(
        json.dumps({"app": "micro", "findings": list(findings)}, ensure_ascii=False),
        encoding="utf-8",
    )
    return path


def metrics_files(runs: Path):
    """Every metrics.json under the runs base dir (eval run dirs only)."""
    if not runs.exists():
        return []
    return sorted(runs.glob("*/metrics.json"))


def load_single_metrics(runs: Path) -> dict:
    files = metrics_files(runs)
    assert len(files) == 1, f"expected exactly one metrics.json, got {files}"
    return json.loads(files[0].read_text(encoding="utf-8"))


def snapshot_tree(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


@pytest.fixture
def runs(tmp_path):
    """Runs base directory inside tmp_path; intentionally not pre-created."""
    return tmp_path / "runs"


@pytest.fixture
def empty_labels(tmp_path):
    """A syntactically valid labels.json with no labelled findings."""
    return write_labels(tmp_path / "labels.json", [])


# ------------------------------------------------------------------ fake model
# ScriptedModel / Turn / ExplodingModel re-stated from test_cli_review.py
# (the suite's convention: each test module restates its stand-ins).


class Turn:
    """One scripted model response (test_cli_review.py pattern, re-stated)."""

    def __init__(self, text: str, tool=None, usage: int = 0):
        self.text = text
        self.tool = tool
        self.usage = usage


class ScriptedModel(Model):
    """Scripted stand-in replaying one Turn per call, with usage metadata."""

    def __init__(self, turns):
        self.turns = list(turns)
        self.calls = 0

    def get_config(self):
        return {"model_id": "fake-model"}

    def update_config(self, **kw):
        pass

    async def structured_output(self, output_model, prompt, system_prompt=None, **kw):
        raise NotImplementedError

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kw):
        assert self.calls < len(self.turns), "model called more times than scripted"
        turn = self.turns[self.calls]
        self.calls += 1
        yield {"messageStart": {"role": "assistant"}}
        yield {"contentBlockStart": {"start": {}}}
        yield {"contentBlockDelta": {"delta": {"text": turn.text}}}
        yield {"contentBlockStop": {}}
        if turn.tool is not None:
            name, tool_input = turn.tool
            yield {
                "contentBlockStart": {
                    "start": {"toolUse": {"toolUseId": f"t{self.calls}", "name": name}}
                }
            }
            yield {
                "contentBlockDelta": {
                    "delta": {"toolUse": {"input": json.dumps(tool_input)}}
                }
            }
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"messageStop": {"stopReason": "end_turn"}}
        half = turn.usage // 2
        yield {
            "metadata": {
                "usage": {
                    "inputTokens": half,
                    "outputTokens": turn.usage - half,
                    "totalTokens": turn.usage,
                },
                "metrics": {"latencyMs": 1},
            }
        }


class ExplodingModel(Model):
    """Stand-in whose stream fails immediately (generic agent-error path)."""

    def get_config(self):
        return {"model_id": "exploding-model"}

    def update_config(self, **kw):
        pass

    async def structured_output(self, output_model, prompt, system_prompt=None, **kw):
        raise NotImplementedError

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kw):
        raise RuntimeError("boom")
        yield  # pragma: no cover — makes this an async generator


def seq_factory(*models):
    """A model_factory handing out the given models, one per review run."""
    it = iter(models)

    def factory():
        return next(it)

    return factory


def single_finding_model(fid="F1"):
    return ScriptedModel([Turn(text=finding_blocks(make_finding(fid)), usage=10)])


def _forbidden_factory():
    raise AssertionError("model_factory must not be called for invalid input")


# ------------------------------------------------- ACC-13: pairwise Jaccard


def test_jaccard_partial_overlap_one_third(tmp_target, runs, empty_labels, capsys):
    """Run sets {A,B} x {B,C} -> Jaccard = |{B}| / |{A,B,C}| = 1/3.

    B is emitted with different ids/titles across the runs — and with CWE-22
    vs CWE-23 (both in the path-traversal group) — so the test fails if the
    keys were ids/titles/raw CWEs instead of (file, function, CWE-group).
    Run 1 additionally emits B twice (key-duplicate) to pin the dedup rule.
    """
    a = make_finding("R1-A", cwe="CWE-89", category="sql-injection", file="a.py", function="fa")
    b1 = make_finding("R1-B", cwe="CWE-22", category="path-traversal", file="b.py", function="fb")
    b1_dup = make_finding("R1-B-dup", cwe="CWE-22", category="path-traversal", file="b.py", function="fb")
    b2 = make_finding("R2-B", cwe="CWE-23", category="path-traversal", file="b.py", function="fb", title="other title")
    c = make_finding("R2-C", cwe="CWE-78", category="command-injection", file="c.py", function="fc")

    rc = cli.main(
        [
            "eval", "--consistency", "2",
            "--target", str(tmp_target),
            "--labels", str(empty_labels),
            "--runs-dir", str(runs),
        ],
        model_factory=seq_factory(
            ScriptedModel([Turn(text=finding_blocks(a, b1, b1_dup), usage=30)]),
            ScriptedModel([Turn(text=finding_blocks(b2, c), usage=30)]),
        ),
    )
    assert rc == 0

    data = load_single_metrics(runs)
    # Full metrics.json structure (design §3 v3).
    assert set(data) == {"runs", "aggregate", "consistency"}
    assert set(data["consistency"]) == {
        "n_requested", "n_valid", "per_run_status", "jaccard_pairs",
    }
    assert data["consistency"]["n_requested"] == 2
    assert data["consistency"]["n_valid"] == 2
    assert data["consistency"]["per_run_status"] == ["ok", "ok"]

    run_ids = [r["run_id"] for r in data["runs"]]
    pairs = data["consistency"]["jaccard_pairs"]
    assert len(pairs) == 1
    assert pairs[0]["jaccard"] == pytest.approx(1 / 3)  # |{B}|=1, |{A,B,C}|=3
    assert {pairs[0]["run_a"], pairs[0]["run_b"]} == set(run_ids)

    # Each successful run has its own report.json in its own run dir.
    for rid in run_ids:
        assert (runs / rid / "report.json").is_file()

    # Human-readable summary with the metrics.json path on stdout.
    out = capsys.readouterr().out
    assert str(metrics_files(runs)[0]) in out


def test_jaccard_both_empty_is_one(tmp_target, runs, empty_labels):
    """Both runs report no findings: empty vs empty counts as fully consistent."""
    rc = cli.main(
        [
            "eval", "--consistency", "2",
            "--target", str(tmp_target),
            "--labels", str(empty_labels),
            "--runs-dir", str(runs),
        ],
        model_factory=seq_factory(
            ScriptedModel([Turn(text="没有发现。", usage=5)]),
            ScriptedModel([Turn(text="没有发现。", usage=5)]),
        ),
    )
    assert rc == 0
    pairs = load_single_metrics(runs)["consistency"]["jaccard_pairs"]
    assert len(pairs) == 1
    assert pairs[0]["jaccard"] == 1.0


def test_jaccard_single_empty_is_zero(tmp_target, runs, empty_labels):
    """Exactly one empty set: consistency is 0 by definition."""
    rc = cli.main(
        [
            "eval", "--consistency", "2",
            "--target", str(tmp_target),
            "--labels", str(empty_labels),
            "--runs-dir", str(runs),
        ],
        model_factory=seq_factory(
            single_finding_model("F1"),
            ScriptedModel([Turn(text="没有发现。", usage=5)]),
        ),
    )
    assert rc == 0
    pairs = load_single_metrics(runs)["consistency"]["jaccard_pairs"]
    assert len(pairs) == 1
    assert pairs[0]["jaccard"] == 0.0


def test_jaccard_function_edge_cases():
    """Unit-level pin of the empty-set rules and the plain ratio."""
    assert evalrunner.jaccard(set(), set()) == 1.0
    assert evalrunner.jaccard({("a.py", "f", "g")}, set()) == 0.0
    assert evalrunner.jaccard(set(), {("a.py", "f", "g")}) == 0.0
    assert evalrunner.jaccard({1, 2}, {2, 3}) == pytest.approx(1 / 3)


# ------------------------------------------------- aggregate: macro average


def test_aggregate_is_macro_average_not_pooled(tmp_target, runs, tmp_path):
    """Two successful runs with T1 precision 1/1 and 1/9.

    Hand-computed expectations:
    - run 1 findings: V1-hit (T1 vuln) + V2-hit (T2 vuln)
        T1 recall 1/1 = 1.0, T1 precision 1/(1+0) = 1.0
        T2 recall 1/1 = 1.0, T2 precision 1/1 = 1.0
        overall_precision 2/2 = 1.0, n_findings 2
    - run 2 findings: V1-hit + 8 distinct T1 trap hits (P1..P8)
        T1 recall 1/1 = 1.0, T1 precision 1/(1+8) = 1/9
        T2 recall 0/1 = 0.0, T2 precision 0/0 = "N/A"
        overall_precision 1/9, n_findings 9
    - aggregate (macro): T1 precision (1 + 1/9)/2 = 5/9 = 0.5555…
      NOT the pooled (1+1)/(2+8) = 0.2; T2 precision averages only run 1
      (n_contributing = 1); T3 has no labels at all -> "N/A" everywhere
      (n_contributing = 0).
    """
    labels = write_labels(
        tmp_path / "macro_labels.json",
        [
            {"id": "V1", "kind": "vuln", "tier": "T1", "cwe": "CWE-89",
             "sink": {"file": "app.py", "function": "run"}},
            *[
                {"id": f"P{i}", "kind": "trap", "tier": "T1", "cwe": "CWE-78",
                 "sink": {"file": "app.py", "function": f"t{i}"}}
                for i in range(1, 9)
            ],
            {"id": "V2", "kind": "vuln", "tier": "T2", "cwe": "CWE-22",
             "sink": {"file": "util.py", "function": "add"}},
        ],
    )
    run1 = [
        make_finding("R1-1"),  # hits V1 (app.py/run/sql-injection)
        make_finding("R1-2", cwe="CWE-22", category="path-traversal",
                     file="util.py", function="add"),  # hits V2
    ]
    run2 = [make_finding("R2-1")] + [
        make_finding(f"R2-T{i}", cwe="CWE-78", category="command-injection",
                     function=f"t{i}", severity="medium")
        for i in range(1, 9)  # hits all 8 T1 traps
    ]
    rc = cli.main(
        [
            "eval", "--consistency", "2",
            "--target", str(tmp_target),
            "--labels", str(labels),
            "--runs-dir", str(runs),
        ],
        model_factory=seq_factory(
            ScriptedModel([Turn(text=finding_blocks(*run1), usage=20)]),
            ScriptedModel([Turn(text=finding_blocks(*run2), usage=20)]),
        ),
    )
    assert rc == 0

    data = load_single_metrics(runs)

    # Per-run metrics recorded as score.py produced them.
    m1 = data["runs"][0]["metrics"]
    m2 = data["runs"][1]["metrics"]
    assert m1["per_tier"]["T1"]["precision"] == 1.0
    assert m2["per_tier"]["T1"]["precision"] == pytest.approx(1 / 9)
    assert m2["per_tier"]["T2"]["precision"] == "N/A"

    agg = data["aggregate"]
    contrib = agg["n_contributing"]

    # Macro average, not pooled: (1 + 1/9) / 2 = 5/9 = 0.5555…, not 0.2.
    assert agg["per_tier.T1.precision"] == pytest.approx(5 / 9)
    assert agg["per_tier.T1.precision"] != pytest.approx(0.2)
    assert contrib["per_tier.T1.precision"] == 2
    assert agg["per_tier.T1.recall"] == 1.0
    assert contrib["per_tier.T1.recall"] == 2

    # N/A in one run: skipped, n_contributing reflects it.
    assert agg["per_tier.T2.precision"] == 1.0
    assert contrib["per_tier.T2.precision"] == 1
    assert agg["per_tier.T2.recall"] == pytest.approx(0.5)  # (1.0 + 0.0) / 2
    assert contrib["per_tier.T2.recall"] == 2

    # All runs N/A: the aggregate itself is "N/A" with zero contributors.
    assert agg["per_tier.T3.recall"] == "N/A"
    assert agg["per_tier.T3.precision"] == "N/A"
    assert contrib["per_tier.T3.recall"] == 0
    assert contrib["per_tier.T3.precision"] == 0

    assert agg["overall_precision"] == pytest.approx(5 / 9)  # (1 + 1/9) / 2
    assert agg["n_findings"] == pytest.approx(5.5)  # (2 + 9) / 2
    assert agg["unmatched"] == 0.0
    assert agg["evidence_verifiable_rate"] == 1.0  # every sink exists, line 1


# --------------------------------------------- ACC-14: failing runs handling


def test_one_failed_run_excluded_from_metrics(tmp_target, runs, empty_labels):
    rc = cli.main(
        [
            "eval", "--consistency", "2",
            "--target", str(tmp_target),
            "--labels", str(empty_labels),
            "--runs-dir", str(runs),
        ],
        model_factory=seq_factory(single_finding_model("F1"), ExplodingModel()),
    )
    assert rc == 0  # at least one successful run

    data = load_single_metrics(runs)
    assert data["runs"][0]["status"] == "ok"
    assert data["runs"][0]["metrics"]["n_findings"] == 1
    assert data["runs"][1]["status"] == "agent_error"
    assert data["runs"][1]["metrics"] is None

    cons = data["consistency"]
    assert cons["n_requested"] == 2
    assert cons["n_valid"] == 1
    assert cons["per_run_status"] == ["ok", "agent_error"]
    assert cons["jaccard_pairs"] == []  # a single valid run has no pairs

    # Aggregate computed from the successful run only.
    assert data["aggregate"]["n_findings"] == 1.0
    assert data["aggregate"]["n_contributing"]["n_findings"] == 1

    # The failed run's dir is retained, without report.json.
    failed_dir = runs / data["runs"][1]["run_id"]
    assert failed_dir.is_dir()
    assert not (failed_dir / "report.json").exists()


def test_all_runs_failed_exits_1_without_metrics(tmp_target, runs, empty_labels, capsys):
    rc = cli.main(
        [
            "eval", "--consistency", "2",
            "--target", str(tmp_target),
            "--labels", str(empty_labels),
            "--runs-dir", str(runs),
        ],
        model_factory=seq_factory(ExplodingModel(), ExplodingModel()),
    )
    assert rc == 1
    # REQ-15: no metrics.json anywhere when no run succeeded.
    assert list(runs.glob("**/metrics.json")) == []
    captured = capsys.readouterr()
    assert "0/2" in captured.err


# ----------------------------------- INV-4 anti-laundering: labels as target


@pytest.mark.parametrize(
    "make_target",
    [
        lambda root: root,  # the labels root itself
        lambda root: root / "shopapp",  # a descendant of the labels root
    ],
    ids=["labels-root", "labels-descendant"],
)
def test_target_inside_labels_rejected_before_copy(
    runs, monkeypatch, capsys, make_target
):
    target = make_target(Path(DEFAULT_LABELS_ROOT))
    assert target.is_dir()  # repo ground truth exists

    def _no_copy(*args, **kwargs):
        raise AssertionError("copytree must not be called for a rejected target")

    monkeypatch.setattr(shutil, "copytree", _no_copy)

    rc = cli.main(
        ["eval", "--target", str(target), "--runs-dir", str(runs)],
        model_factory=_forbidden_factory,
    )
    assert rc == 2
    # Nothing was created: not even the runs base directory.
    assert not runs.exists()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "labels" in captured.err


# ------------------------------------------- ACC-07 (eval part): two evals


def test_two_evals_keep_all_artifacts(tmp_target, runs, empty_labels):
    rc1 = cli.main(
        [
            "eval",
            "--target", str(tmp_target),
            "--labels", str(empty_labels),
            "--runs-dir", str(runs),
        ],
        model_factory=seq_factory(single_finding_model("F1")),
    )
    assert rc1 == 0
    first_metrics_path = metrics_files(runs)[0]
    first_metrics_bytes = first_metrics_path.read_bytes()
    first_child = json.loads(first_metrics_bytes)["runs"][0]["run_id"]
    first_report_bytes = (runs / first_child / "report.json").read_bytes()

    rc2 = cli.main(
        [
            "eval",
            "--target", str(tmp_target),
            "--labels", str(empty_labels),
            "--runs-dir", str(runs),
        ],
        model_factory=seq_factory(single_finding_model("F2")),
    )
    assert rc2 == 0

    # Two evals -> two distinct metrics.json in two distinct eval run dirs,
    # plus one review run dir each: four run dirs in total.
    files = metrics_files(runs)
    assert len(files) == 2
    assert files[0].parent != files[1].parent
    assert len([p for p in runs.iterdir() if p.is_dir()]) == 4

    # The first eval's artifacts are untouched by the second.
    assert first_metrics_path.read_bytes() == first_metrics_bytes
    assert (runs / first_child / "report.json").read_bytes() == first_report_bytes

    # Both metrics files are independently readable and reference their own run.
    second_path = files[0] if files[1] == first_metrics_path else files[1]
    second_child = json.loads(second_path.read_text(encoding="utf-8"))["runs"][0]["run_id"]
    assert second_child != first_child
    assert (runs / second_child / "report.json").is_file()


# ------------------------------------- the reviews run on a copy (REQ-09)


def test_review_runs_on_copy_and_original_is_untouched(
    tmp_target, runs, empty_labels, monkeypatch
):
    before = snapshot_tree(tmp_target)
    captured: dict[str, Any] = {}

    def spy(target_root, run_store, model=None, token_limit=None, labels_root=None):
        root = Path(target_root)
        captured.setdefault("roots", []).append(os.path.realpath(str(root)))
        captured["files"] = sorted(
            str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()
        )
        return real_build_agent(
            target_root,
            run_store,
            model=model,
            token_limit=token_limit,
            labels_root=labels_root,
        )

    monkeypatch.setattr(evalrunner, "build_agent", spy)

    rc = cli.main(
        [
            "eval", "--consistency", "2",
            "--target", str(tmp_target),
            "--labels", str(empty_labels),
            "--runs-dir", str(runs),
        ],
        model_factory=seq_factory(
            single_finding_model("F1"), single_finding_model("F2")
        ),
    )
    assert rc == 0

    orig_real = os.path.realpath(str(tmp_target))
    assert len(captured["roots"]) == 2
    # Both runs audited the same copy — and never the original target.
    assert len(set(captured["roots"])) == 1
    copy_real = captured["roots"][0]
    assert copy_real != orig_real
    assert os.path.commonpath([orig_real, copy_real]) != orig_real
    # The copy is a faithful copy of the target tree.
    assert captured["files"] == sorted(before)

    # The original target was not written to: same files, same bytes.
    assert snapshot_tree(tmp_target) == before


def test_labels_subtree_inside_target_excluded_from_copy(
    tmp_path, runs, monkeypatch
):
    """A target that physically contains the labels tree: the copy omits it."""
    target = tmp_path / "bigtarget"
    target.mkdir()
    (target / "code.py").write_text("x = 1\n", encoding="utf-8")
    labels_inside = target / "labels_inside"
    (labels_inside / "deep").mkdir(parents=True)
    (labels_inside / "labels.json").write_text("{}", encoding="utf-8")
    (labels_inside / "deep" / "notes.txt").write_text("secret\n", encoding="utf-8")

    scoring_labels = write_labels(tmp_path / "labels.json", [])
    captured: dict[str, Any] = {}

    def spy(target_root, run_store, model=None, token_limit=None, labels_root=None):
        root = Path(target_root)
        captured["files"] = sorted(
            str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()
        )
        return real_build_agent(
            target_root,
            run_store,
            model=model,
            token_limit=token_limit,
            labels_root=labels_root,
        )

    monkeypatch.setattr(evalrunner, "build_agent", spy)

    rc = evalrunner.run_eval(
        target=str(target),
        labels=str(scoring_labels),
        consistency=1,
        runs_dir=str(runs),
        model_factory=seq_factory(ScriptedModel([Turn(text="没有发现。", usage=5)])),
        labels_root=str(labels_inside),
    )
    assert rc == 0
    assert captured["files"] == ["code.py"]
    assert not any("labels_inside" in f for f in captured["files"])
