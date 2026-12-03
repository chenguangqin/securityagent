"""AgentCore entrypoint for the security review agent (TASK-009).

``POST /invocations`` payload contract::

    {"action": "review", "target": "<directory to review>"}

The handler shares its agent construction with the CLI through
:func:`core.agent.build_agent` (REQ-12 / ACC-10): one prompt, one tool set,
one hook wiring — ``main.py`` maintains none of its own.

Layout, for testability:

- :func:`handle_review` holds the whole flow (validate -> RunStore ->
  build_agent -> invoke -> read back findings -> commit -> respond) and is
  directly callable with an injected stand-in model and runs base dir;
- the ``@app.entrypoint`` function :func:`invoke` is a thin shell delegating
  to it.

Errors are returned as structured objects, never raised to the server loop::

    {"error": {"code": "<machine-readable>", "message": "<human-readable>"}}

Payload validation (unknown action, missing/invalid target) happens before a
run directory is created, so a rejected request leaves no trace under runs/.

The handler returns the assembled whole (JSON object) rather than streaming:
the bedrock-agentcore SDK does support generator handlers (text/event-stream),
but the run directory path must trail the response and is only known after
``RunStore.commit`` — and the shared core drives the agent synchronously, so
there are no incremental chunks to stream.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Mapping, Optional

from bedrock_agentcore.runtime import BedrockAgentCoreApp
from strands.models import Model
from strands.types.exceptions import EventLoopException

from core.agent import build_agent
from core.cli import DEFAULT_TOKEN_LIMIT
from core.runstore import (
    BudgetExceededError,
    ReportValidationError,
    RunStore,
    redact_text,
)

app = BedrockAgentCoreApp()
log = app.logger

#: Default runs base, anchored to this package dir (not the process cwd).
DEFAULT_RUNS_BASE = Path(__file__).resolve().parent / "runs"

#: Kick-off user message; all review instructions live in the system prompt
#: (core/prompts/review_v1.md) owned by the shared core.
REVIEW_KICKOFF_PROMPT = "请对目标目录进行只读安全审查,按系统提示输出 finding 块。"


def _error(code: str, message: str, **extra: Any) -> dict[str, Any]:
    """Structured error envelope: {"error": {"code", "message", ...}}."""
    return {"error": {"code": code, "message": message, **extra}}


def _read_findings(path: Path) -> list[dict[str, Any]]:
    """Read back the findings work artifact (one JSON object per line)."""
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def handle_review(
    payload: Mapping[str, Any],
    model: Optional[Model] = None,
    runs_base: str | Path | None = None,
    token_limit: Optional[int] = DEFAULT_TOKEN_LIMIT,
) -> dict[str, Any]:
    """Run one security review for ``payload`` and return the response object.

    Parameters
    ----------
    payload:
        ``{"action": "review", "target": "<dir>"}``. Any other action is
        rejected; ``target`` must name an existing directory.
    model:
        Injectable model stand-in (tests). ``None`` defers to the shared
        core's default (``model.load.load_model()``, loaded lazily inside
        :func:`core.agent.build_agent` — never touched when injected).
    runs_base:
        Base directory for run dirs; defaults to ``<package>/runs``.
    token_limit:
        Cumulative totalTokens budget, passed through to
        :func:`core.agent.build_agent` and settled again at commit. Defaults
        to ``core.cli.DEFAULT_TOKEN_LIMIT`` (COR-01: the payload cannot
        override it); ``None`` disables the budget.

    Returns
    -------
    On success: ``{"response": "<agent text>\\n\\nrun_dir: <path>",
    "run_dir": "<path>", "report_path": "<path>"}`` — the response text ends
    with the run directory path. On failure: the structured ``_error`` form.
    """
    # -- payload validation: before any run directory is created ------------
    if not isinstance(payload, Mapping):
        return _error("invalid_payload", "payload must be a JSON object")
    action = payload.get("action")
    if action != "review":
        return _error(
            "unknown_action",
            f"unsupported action: {action!r}; only 'review' is supported",
        )
    target = payload.get("target")
    if not target or not isinstance(target, str):
        return _error(
            "missing_target",
            "payload must include 'target': the directory to review",
        )
    target_path = Path(target)
    if not target_path.is_dir():
        return _error(
            "invalid_target",
            f"target does not exist or is not a directory: {target}",
        )

    # -- run: shared core end to end ----------------------------------------
    run_store = RunStore(base_dir=runs_base if runs_base is not None else DEFAULT_RUNS_BASE)
    # S08: the target may carry secrets in its path name — redact before logging.
    log.info(
        "review run %s started for target %s", run_store.run_id, redact_text(target)
    )
    started = time.monotonic()
    built = build_agent(target_path, run_store, model=model, token_limit=token_limit)

    try:
        result = built.agent(REVIEW_KICKOFF_PROMPT)
    except EventLoopException as exc:
        # BudgetHook's in-loop stop rides inside EventLoopException
        # (unwrap via original_exception, spike S-3 (2)).
        original = exc.original_exception
        if isinstance(original, BudgetExceededError):
            return _error(
                "budget_exceeded", str(original), run_dir=str(run_store.run_dir)
            )
        raise

    findings = _read_findings(run_store.findings_work_path)
    usage = dict(built.agent.event_loop_metrics.accumulated_usage)

    try:
        report_path = run_store.commit(
            target=str(target_path),
            findings=findings,
            config=built.config,
            usage=usage,
            elapsed_s=round(time.monotonic() - started, 3),
            budget={"totalTokens": built.token_limit},
        )
    except BudgetExceededError as exc:
        # Overrun only in the final response: settled at commit (no later
        # BeforeModelCallEvent existed for the hook to intercept).
        return _error("budget_exceeded", str(exc), run_dir=str(run_store.run_dir))
    except ReportValidationError as exc:
        return _error("report_invalid", str(exc), run_dir=str(run_store.run_dir))

    log.info("review run %s committed: %s", run_store.run_id, report_path)
    # S08: the agent text leaves the process here — same redaction as every
    # other exit surface.
    response_text = redact_text(f"{result}\n\nrun_dir: {run_store.run_dir}")
    return {
        "response": response_text,
        "run_dir": str(run_store.run_dir),
        "report_path": str(report_path),
    }


@app.entrypoint
def invoke(payload, context=None):
    """Thin shell over :func:`handle_review`; see module docstring."""
    log.info("invocation received")
    return handle_review(payload)


if __name__ == "__main__":
    app.run()
