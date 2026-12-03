"""Tests for the CLI ``review`` subcommand (TASK-006).

All tests call :func:`core.cli.main` directly with a scripted stand-in model
injected via ``model_factory`` (spike S-1/S-2 pattern, zero real model calls).
The small target directory comes from the shared ``tmp_target`` fixture; the
runs base directory is pointed into ``tmp_path`` via ``--runs-dir`` (or the
``SECURITY_AGENT_RUNS_DIR`` environment variable). Covered:

- ACC-01: a completed review places report.json (valid against the external
  contract schema) and report.md in the run directory; exit 0; the run
  directory path is printed to stdout;
- ACC-02: a nonexistent path or a file (not a directory) exits 2 and creates
  no run directory at all (REQ-05);
- ACC-07 (review part): two consecutive reviews land in two distinct run
  directories and do not overwrite each other's artifacts;
- budget exceeded (both the in-loop BudgetHook path and the commit-settlement
  path): exit 1, run directory retained, no report.json;
- any other agent error: exit 1, run directory retained, no report.json.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import jsonschema
import pytest
from strands.models import Model

from core import cli
from core.runstore import DEFAULT_SCHEMA_PATH


# --------------------------------------------------------------------- helpers


def make_finding(fid="F-001"):
    """A finding dict with every required field of findings.schema.json."""
    return {
        "id": fid,
        "cwe": "CWE-89",
        "category": "sql-injection",
        "severity": "high",
        "title": "SQL injection in order lookup",
        "sink": {"file": "app.py", "function": "run", "line": 4},
    }


def finding_block(obj) -> str:
    return "```finding\n" + json.dumps(obj, ensure_ascii=False) + "\n```"


def read_jsonl(path: Path):
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def run_dirs(runs: Path):
    """Run directories under the runs base dir (empty if it does not exist)."""
    if not runs.exists():
        return []
    return sorted(p for p in runs.iterdir() if p.is_dir())


@pytest.fixture
def runs(tmp_path):
    """Runs base directory inside tmp_path; intentionally not pre-created."""
    return tmp_path / "runs"


# ------------------------------------------------------------------ fake model


@dataclass
class Turn:
    """One scripted model response (test_agent.py pattern, re-stated here).

    tool: optional (tool_name, input_dict) — appended as a toolUse block with
    stopReason tool_use so the agent loops into another model call.
    usage: totalTokens reported for this call.
    """

    text: str
    tool: Optional[tuple[str, dict[str, Any]]] = None
    usage: int = 0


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


def factory_for(*turns):
    """A model_factory producing a fresh ScriptedModel per invocation."""

    def factory():
        return ScriptedModel(list(turns))

    return factory


# ------------------------------------------------------- ACC-01: completed run


def test_review_completes_with_both_artifacts(tmp_target, runs, capsys):
    f1 = make_finding("F1")
    rc = cli.main(
        ["review", str(tmp_target), "--runs-dir", str(runs), "--token-limit", "10000"],
        model_factory=factory_for(
            Turn(
                text="审查中。\n" + finding_block(f1) + "\n继续探查。",
                tool=("list_dir", {"path": "."}),
                usage=120,
            ),
            Turn(text="审查完成,无新增发现。", usage=80),
        ),
    )
    assert rc == 0

    dirs = run_dirs(runs)
    assert len(dirs) == 1
    run_dir = dirs[0]

    # stdout carries exactly the run directory path.
    assert capsys.readouterr().out.strip() == str(run_dir)

    # Both artifacts exist.
    report_path = run_dir / "report.json"
    assert report_path.is_file()
    assert (run_dir / "report.md").is_file()

    # report.json passes the external contract schema.
    report = json.loads(report_path.read_text(encoding="utf-8"))
    schema = json.loads(DEFAULT_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(report)

    # Content wired through: target, findings from the work artifact, config,
    # usage from the loop metrics. (Only the path tail is asserted — long tmp
    # path segments may legitimately be redacted by the run store.)
    assert report["target"].endswith("target")
    assert [f["id"] for f in report["findings"]] == ["F1"]
    assert report["config"]["prompt_version"] == "review_v1"
    assert report["config"]["model_id"] == "fake-model"
    assert report["config"]["token_limit"] == 10_000
    assert report["usage"]["totalTokens"] == 200
    assert report["elapsed_s"] >= 0


# -------------------------------------------------------- ACC-02: invalid input


def _forbidden_factory():
    raise AssertionError("model_factory must not be called for invalid input")


def test_nonexistent_target_exits_2_without_run_dir(tmp_path, runs, capsys):
    rc = cli.main(
        ["review", str(tmp_path / "no-such-dir"), "--runs-dir", str(runs)],
        model_factory=_forbidden_factory,
    )
    assert rc == 2
    # REQ-05: nothing was created — not even the runs base directory.
    assert not runs.exists()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "no-such-dir" in captured.err


def test_file_target_exits_2_without_run_dir(tmp_path, runs, capsys):
    target_file = tmp_path / "app.py"
    target_file.write_text("x = 1\n", encoding="utf-8")
    rc = cli.main(
        ["review", str(target_file), "--runs-dir", str(runs)],
        model_factory=_forbidden_factory,
    )
    assert rc == 2
    assert not runs.exists()
    assert "app.py" in capsys.readouterr().err


# ------------------------------------------- ACC-07 (review part): two reviews


def test_two_reviews_use_distinct_run_dirs_without_overwrite(tmp_target, runs, capsys):
    rc1 = cli.main(
        ["review", str(tmp_target), "--runs-dir", str(runs)],
        model_factory=factory_for(Turn(text=finding_block(make_finding("F1")), usage=50)),
    )
    first_dir = Path(capsys.readouterr().out.strip())
    first_report = (first_dir / "report.json").read_text(encoding="utf-8")
    first_md = (first_dir / "report.md").read_text(encoding="utf-8")

    rc2 = cli.main(
        ["review", str(tmp_target), "--runs-dir", str(runs)],
        model_factory=factory_for(Turn(text=finding_block(make_finding("F2")), usage=60)),
    )
    second_dir = Path(capsys.readouterr().out.strip())

    assert rc1 == rc2 == 0
    assert first_dir != second_dir
    assert sorted(run_dirs(runs)) == sorted([first_dir, second_dir])

    # The first run's artifacts are untouched by the second run.
    assert (first_dir / "report.json").read_text(encoding="utf-8") == first_report
    assert (first_dir / "report.md").read_text(encoding="utf-8") == first_md

    r1 = json.loads(first_report)
    r2 = json.loads((second_dir / "report.json").read_text(encoding="utf-8"))
    assert [f["id"] for f in r1["findings"]] == ["F1"]
    assert [f["id"] for f in r2["findings"]] == ["F2"]
    assert r1["run_id"] != r2["run_id"]


# --------------------------------------------------------- budget: exit 1 paths


def test_budget_exceeded_in_loop_exits_1_without_report(tmp_target, runs, capsys):
    """BudgetHook intercepts at the next BeforeModelCallEvent (lag-by-one)."""
    rc = cli.main(
        ["review", str(tmp_target), "--runs-dir", str(runs), "--token-limit", "50"],
        model_factory=factory_for(
            Turn(text="第一轮探查。", tool=("list_dir", {"path": "."}), usage=150),
            Turn(text="第二轮探查。", tool=("list_dir", {"path": "."}), usage=150),
            Turn(text="收尾。", usage=10),
        ),
    )
    assert rc == 1

    # Run directory retained, but incomplete: no report.json / report.md.
    dirs = run_dirs(runs)
    assert len(dirs) == 1
    run_dir = dirs[0]
    assert not (run_dir / "report.json").exists()
    assert not (run_dir / "report.md").exists()

    captured = capsys.readouterr()
    assert captured.out == ""  # the success-path output never happens
    assert "budget_exceeded" in captured.err

    # The failure is recorded as an event in the run directory.
    events = read_jsonl(run_dir / "events.jsonl")
    assert any(
        e.get("type") == "run_incomplete" and e.get("reason") == "budget_exceeded"
        for e in events
    )


def test_budget_overrun_settled_at_commit_exits_1(tmp_target, runs, capsys):
    """Overrun only in the final response: no later Before hook exists, so the
    commit sequence's budget settlement raises BudgetExceededError instead."""
    f1 = make_finding("F1")
    rc = cli.main(
        ["review", str(tmp_target), "--runs-dir", str(runs), "--token-limit", "100"],
        model_factory=factory_for(Turn(text=finding_block(f1), usage=500)),
    )
    assert rc == 1

    dirs = run_dirs(runs)
    assert len(dirs) == 1
    run_dir = dirs[0]
    assert not (run_dir / "report.json").exists()
    # The work artifact is retained for inspection.
    assert read_jsonl(run_dir / "findings.work.jsonl") == [f1]
    assert "budget_exceeded" in capsys.readouterr().err


# ----------------------------------------------------- generic agent error path


def test_agent_error_exits_1_run_dir_retained(tmp_target, runs, capsys):
    rc = cli.main(
        ["review", str(tmp_target), "--runs-dir", str(runs)],
        model_factory=ExplodingModel,
    )
    assert rc == 1
    dirs = run_dirs(runs)
    assert len(dirs) == 1
    assert not (dirs[0] / "report.json").exists()
    err = capsys.readouterr().err
    assert "agent_error" in err
    assert "boom" in err
    events = read_jsonl(dirs[0] / "events.jsonl")
    assert any(e.get("type") == "run_incomplete" for e in events)


# ------------------------------------------------- runs dir via environment var


def test_runs_dir_from_environment_variable(tmp_target, runs, monkeypatch, capsys):
    monkeypatch.setenv("SECURITY_AGENT_RUNS_DIR", str(runs))
    rc = cli.main(
        ["review", str(tmp_target)],
        model_factory=factory_for(Turn(text=finding_block(make_finding("F1")), usage=10)),
    )
    assert rc == 0
    dirs = run_dirs(runs)
    assert len(dirs) == 1
    assert (dirs[0] / "report.json").is_file()
    assert capsys.readouterr().out.strip() == str(dirs[0])
