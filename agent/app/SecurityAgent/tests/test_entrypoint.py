"""Tests for the AgentCore entrypoint (TASK-009). Zero real model calls.

main.py must be a thin shell over the shared core (REQ-12 / ACC-10):

- same-source construction: main.build_agent is literally
  core.agent.build_agent (same function object), so the entrypoint can never
  drift from the CLI's prompt/tools/hooks;
- handle_review() is directly callable with an injected stand-in model
  (ScriptedModel from tests.test_agent) and an isolated runs base dir —
  no dev server, no Bedrock;
- payload validation happens before any run directory is created.
"""

import json
from pathlib import Path

import core.agent
import main
from tests.test_agent import ScriptedModel, Turn, finding_block, make_finding


def read_jsonl(path: Path):
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def run_dirs(runs_base: Path):
    """Run directories created under the runs base (empty if base absent)."""
    if not runs_base.exists():
        return []
    return [p for p in runs_base.iterdir() if p.is_dir()]


# ------------------------------------------------- shared-core construction


def test_entrypoint_uses_the_shared_build_agent():
    # Same function object, not a copy or a re-implementation (REQ-12/ACC-10):
    # main.py must not maintain its own prompt/tools/model wiring.
    assert main.build_agent is core.agent.build_agent


def test_entrypoint_is_registered_and_delegates_to_handle_review(tmp_path):
    # The @app.entrypoint shell is the registered handler...
    assert main.app.handlers["main"] is main.invoke
    # ...and delegates to handle_review: an invalid payload produces the same
    # structured error through the shell, with no server involved.
    result = main.invoke({"action": "nonsense"}, None)
    assert result["error"]["code"] == "unknown_action"


# ------------------------------------------------------------- happy path


def test_review_happy_path_places_report_and_returns_run_dir(tmp_target, tmp_path):
    f1 = make_finding(id="F1")
    model = ScriptedModel(
        [
            Turn(
                text="审查中。\n" + finding_block(f1) + "\n继续探查。",
                tool=("list_dir", {"path": "."}),
                usage=120,
            ),
            Turn(text="审查完成,无新增发现。", usage=80),
        ]
    )
    runs_base = tmp_path / "runs"

    result = main.handle_review(
        {"action": "review", "target": str(tmp_target)},
        model=model,
        runs_base=runs_base,
    )

    assert "error" not in result
    assert model.calls == 2

    # Exactly one run directory, reported back to the caller.
    dirs = run_dirs(runs_base)
    assert len(dirs) == 1
    run_dir = Path(result["run_dir"])
    assert run_dir == dirs[0]

    # The response text ends with the run directory path.
    assert str(run_dir) in result["response"]
    assert result["response"].rstrip().endswith(str(run_dir))
    # The agent's final text made it into the response.
    assert "审查完成" in result["response"]

    # report.json landed in the run dir via the shared commit sequence.
    report_path = run_dir / "report.json"
    assert report_path.is_file()
    assert result["report_path"] == str(report_path)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert [f["id"] for f in report["findings"]] == ["F1"]
    assert report["config"]["prompt_version"] == "review_v1"
    assert report["config"]["model_id"] == "fake-model"
    assert report["usage"]["totalTokens"] == 200
    # report.md accompanies it, and the work artifact holds the finding.
    assert (run_dir / "report.md").is_file()
    assert read_jsonl(run_dir / "findings.work.jsonl") == [f1]


# ------------------------------------------------------- payload validation


def test_unknown_action_is_rejected_without_a_run(tmp_target, tmp_path):
    runs_base = tmp_path / "runs"
    result = main.handle_review(
        {"action": "chat", "target": str(tmp_target)}, runs_base=runs_base
    )
    assert result["error"]["code"] == "unknown_action"
    assert "chat" in result["error"]["message"]
    assert run_dirs(runs_base) == []


def test_missing_action_is_rejected_without_a_run(tmp_target, tmp_path):
    runs_base = tmp_path / "runs"
    result = main.handle_review({"target": str(tmp_target)}, runs_base=runs_base)
    assert result["error"]["code"] == "unknown_action"
    assert run_dirs(runs_base) == []


def test_missing_target_is_rejected_without_a_run(tmp_path):
    runs_base = tmp_path / "runs"
    result = main.handle_review({"action": "review"}, runs_base=runs_base)
    assert result["error"]["code"] == "missing_target"
    assert run_dirs(runs_base) == []


def test_nonexistent_target_is_rejected_without_a_run(tmp_path):
    runs_base = tmp_path / "runs"
    missing = tmp_path / "no-such-dir"
    result = main.handle_review(
        {"action": "review", "target": str(missing)}, runs_base=runs_base
    )
    assert result["error"]["code"] == "invalid_target"
    assert str(missing) in result["error"]["message"]
    assert run_dirs(runs_base) == []


def test_file_target_is_rejected_without_a_run(tmp_path):
    runs_base = tmp_path / "runs"
    not_a_dir = tmp_path / "file.py"
    not_a_dir.write_text("x = 1\n")
    result = main.handle_review(
        {"action": "review", "target": str(not_a_dir)}, runs_base=runs_base
    )
    assert result["error"]["code"] == "invalid_target"
    assert run_dirs(runs_base) == []
