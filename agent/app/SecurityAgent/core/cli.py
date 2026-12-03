"""CLI for the security review run (TASK-006).

``security-agent review <target_dir> [--token-limit N]`` drives one complete
review run:

1. validate the input — a missing or non-directory target exits 2 *before*
   any run directory is created (REQ-05);
2. create the run directory (:class:`core.runstore.RunStore`; the base dir
   defaults to ``runs``, overridable with ``--runs-dir`` or the
   ``SECURITY_AGENT_RUNS_DIR`` environment variable);
3. wire the agent (:func:`core.agent.build_agent`) and invoke it with the
   review instruction over the target;
4. read the findings back from the ``findings.work.jsonl`` work artifact and
   run the full commit sequence (:meth:`RunStore.commit` — report.md and the
   atomic report.json placement live there, the CLI does not re-implement
   them), then print the run directory path to stdout.

Exit codes: 0 — run completed (report.json placed); 1 — run incomplete
(budget exceeded in-loop via :class:`core.agent.BudgetExceeded` unwrapped from
``EventLoopException``, at-commit via :class:`BudgetExceededError`, or any
other agent error; the run directory is retained without report.json);
2 — invalid input (no run directory is created).

``security-agent eval [--consistency N] [--target DIR] [--labels FILE]``
(TASK-008) delegates to :func:`core.evalrunner.run_eval`: copy the target,
drive N review runs over the copy, score each successful run and write
metrics.json. Same ``--runs-dir``/environment-variable handling and the same
exit-code convention (0 — at least one successful run; 1 — none; 2 — invalid
input, nothing created).

``main`` accepts an injectable ``model_factory`` so tests can run with a
scripted stand-in model; when omitted, ``build_agent`` lazily loads the real
model via ``model.load.load_model``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

from strands.types.exceptions import EventLoopException

from .agent import build_agent
from .runstore import BudgetExceededError, RunStore

__all__ = ["RUNS_DIR_ENV", "main"]

#: Environment variable overriding the runs base directory (tests, deploys).
RUNS_DIR_ENV = "SECURITY_AGENT_RUNS_DIR"

#: Default runs base directory, relative to the current working directory.
DEFAULT_RUNS_DIR = "runs"

#: Default cumulative totalTokens budget for a review run (NFR-01, TASK-011).
#: Formula (DESIGN §8): ceil(measured single-review totalTokens × 2.5 ÷ 10000)
#: × 10000. Measured 2026-12-03 over eval/targets/shopapp (run
#: 20261203T103453Z-84274-dpe6): usage.totalTokens = 90553 →
#: ceil(90553 × 2.5 / 10000) × 10000 = 230000.
DEFAULT_TOKEN_LIMIT = 230_000


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-agent",
        description="Security review agent over a local code directory.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    review = sub.add_parser(
        "review", help="run one security review over a target directory"
    )
    review.add_argument(
        "target_dir", help="root directory of the code under review"
    )
    review.add_argument(
        "--token-limit",
        type=int,
        default=DEFAULT_TOKEN_LIMIT,
        help=(
            "cumulative totalTokens budget for the run "
            f"(default: {DEFAULT_TOKEN_LIMIT})"
        ),
    )
    review.add_argument(
        "--runs-dir",
        default=None,
        help=(
            "base directory for run artifacts "
            f"(default: ${RUNS_DIR_ENV} or '{DEFAULT_RUNS_DIR}')"
        ),
    )

    evaluate = sub.add_parser(
        "eval",
        help="run the evaluation harness (copy target, N reviews, score)",
    )
    evaluate.add_argument(
        "--consistency",
        type=int,
        default=1,
        metavar="N",
        help="number of independent review runs over the same copy (default: 1)",
    )
    evaluate.add_argument(
        "--target",
        default=None,
        help="target directory to audit (default: repo eval/targets/shopapp)",
    )
    evaluate.add_argument(
        "--labels",
        default=None,
        help=(
            "labels.json used for scoring "
            "(default: repo eval/labels/shopapp/labels.json)"
        ),
    )
    evaluate.add_argument(
        "--runs-dir",
        default=None,
        help=(
            "base directory for run artifacts "
            f"(default: ${RUNS_DIR_ENV} or '{DEFAULT_RUNS_DIR}')"
        ),
    )
    return parser


def _review_instruction(target: Path) -> str:
    """The user-turn instruction handed to the reviewing agent."""
    return (
        f"请对目标代码目录执行安全审查:{target}\n"
        "使用只读工具(list_dir / read_file / grep)探查代码,"
        "按系统提示要求的 ```finding 格式输出每一个发现,完成后给出简短总结。"
    )


def _read_work_findings(path: Path) -> list[dict[str, Any]]:
    """Findings read back from findings.work.jsonl (one JSON object per line)."""
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _classify_failure(exc: Exception) -> tuple[str, str]:
    """(reason, detail) for an incomplete run.

    A :class:`core.agent.BudgetExceeded` raised inside the loop reaches us
    wrapped in strands' ``EventLoopException`` — unwrap via
    ``original_exception`` (spike S-3 (2)). It subclasses
    :class:`BudgetExceededError`, so the in-loop and at-commit overruns are
    classified uniformly.
    """
    original: BaseException = exc
    if isinstance(exc, EventLoopException) and exc.original_exception is not None:
        original = exc.original_exception
    if isinstance(original, BudgetExceededError):
        return "budget_exceeded", str(original)
    return "agent_error", f"{type(original).__name__}: {original}"


def _log_event_safely(store: RunStore, event: Mapping[str, Any]) -> None:
    """Best-effort event logging: never mask the original failure."""
    try:
        store.log_event(event)
    except Exception:  # pragma: no cover — diagnostics only
        pass


def _cmd_review(
    args: argparse.Namespace, model_factory: Optional[Callable[[], Any]]
) -> int:
    # Input validation first: exit 2 with no run directory created (REQ-05).
    target = Path(args.target_dir)
    if not target.is_dir():
        print(
            f"error: target_dir does not exist or is not a directory: {target}",
            file=sys.stderr,
        )
        return 2

    runs_dir = args.runs_dir or os.environ.get(RUNS_DIR_ENV) or DEFAULT_RUNS_DIR
    store = RunStore(base_dir=runs_dir)

    start = time.monotonic()
    try:
        model = model_factory() if model_factory is not None else None
        built = build_agent(
            target, store, model=model, token_limit=args.token_limit
        )
        built.agent(_review_instruction(target))

        usage = dict(built.agent.event_loop_metrics.accumulated_usage or {})
        store.commit(
            target=str(target),
            findings=_read_work_findings(store.findings_work_path),
            config=built.config,
            usage=usage,
            elapsed_s=round(time.monotonic() - start, 3),
            budget={"totalTokens": built.token_limit},
        )
    except Exception as exc:
        reason, detail = _classify_failure(exc)
        _log_event_safely(
            store, {"type": "run_incomplete", "reason": reason, "detail": detail}
        )
        print(
            f"run {store.run_id} incomplete ({reason}): {detail}\n"
            f"work artifacts retained in: {store.run_dir}",
            file=sys.stderr,
        )
        return 1

    # COR-08: the run is committed; output failures (closed pipe etc.) must
    # not turn a completed run into a non-zero exit.
    try:
        print(store.run_dir)
        sys.stdout.flush()
    except Exception:  # BrokenPipeError and friends: swallowed by design
        pass
    return 0


def _cmd_eval(
    args: argparse.Namespace, model_factory: Optional[Callable[[], Any]]
) -> int:
    # Lazy import: the review path never pays for the eval machinery, and the
    # cli <-> evalrunner pair stays cycle-free at import time.
    from .evalrunner import run_eval

    runs_dir = args.runs_dir or os.environ.get(RUNS_DIR_ENV) or DEFAULT_RUNS_DIR
    return run_eval(
        target=args.target,
        labels=args.labels,
        consistency=args.consistency,
        runs_dir=runs_dir,
        model_factory=model_factory,
    )


def main(
    argv: Optional[Sequence[str]] = None,
    model_factory: Optional[Callable[[], Any]] = None,
) -> int:
    """Entry point (``security-agent``). Returns the process exit code.

    ``model_factory`` is a testability hook: when provided, it is called once
    per run and the resulting model stand-in is injected into ``build_agent``
    (no real model is ever loaded).
    """
    args = _build_parser().parse_args(argv)
    if args.command == "eval":
        return _cmd_eval(args, model_factory)
    assert args.command == "review"  # argparse enforces the subcommand set
    return _cmd_review(args, model_factory)
