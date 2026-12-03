"""Evaluation runner for the CLI ``eval`` subcommand (TASK-008).

``security-agent eval [--consistency N] [--target DIR] [--labels FILE]``
drives one evaluation (REQ-08/09/11/15, INV-4 anti-laundering):

1. validate the input *before creating anything* — a bad target/labels/N, or
   a target whose realpath is the labels root or one of its descendants
   (anti-laundering, design §5), exits 2 with no run directory and no copy;
2. copy the target into a fresh temp directory with
   ``shutil.copytree(symlinks=True)`` — links are copied as links, never
   dereferenced (a link into labels stays a link; the tool layer's realpath
   gate blocks it at access time). When the target tree physically contains
   the labels root, that subtree is excluded from the copy;
3. drive N independent review runs over the copy — each with its own
   :class:`core.runstore.RunStore` directory, the same
   :func:`core.agent.build_agent`/commit flow as the ``review`` subcommand,
   and the same ``model_factory`` test seam;
4. score every successful run (report.json present) through the frozen
   ``eval/scripts/score.py`` interface (subprocess, ``--target`` = the copy);
5. assemble ``metrics.json`` in the eval's own run directory (atomic tmp
   write + fsync + ``os.rename``, redacted like every artifact):
   ``{runs, aggregate, consistency}`` per design §3 v3 — the aggregate is a
   **macro average** (per metric: arithmetic mean over the successful runs
   with a numeric value, ``n_contributing`` per metric, all-N/A stays
   "N/A"); consistency is the pairwise Jaccard over deduped finding keys
   (score.py's key semantics, re-computed from each run's report.json;
   both-empty = 1, single-empty = 0).

Exit codes: 0 — at least one successful run (metrics.json placed);
1 — no successful run (REQ-15: no metrics.json); 2 — invalid input
(nothing created at all).
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

from .agent import build_agent
from .runstore import RunStore, redact_obj
from .tools import DEFAULT_LABELS_ROOT

__all__ = [
    "DEFAULT_LABELS",
    "DEFAULT_TARGET",
    "METRIC_KEYS",
    "SCORE_SCRIPT",
    "jaccard",
    "run_eval",
]

# Repo layout: <repo>/agent/app/SecurityAgent/core/evalrunner.py -> <repo>
_REPO_ROOT = Path(__file__).resolve().parents[4]

#: Default target: the shopapp range (repo eval/targets/shopapp).
DEFAULT_TARGET = _REPO_ROOT / "eval" / "targets" / "shopapp"

#: Default labels: repo eval/labels/shopapp/labels.json.
DEFAULT_LABELS = _REPO_ROOT / "eval" / "labels" / "shopapp" / "labels.json"

#: Frozen scorer interface (design §3): python3 score.py --report R --labels L
#: --target DIR --json -> one compact metrics JSON line on stdout.
SCORE_SCRIPT = _REPO_ROOT / "eval" / "scripts" / "score.py"

#: Flattened metric names the aggregate macro-averages over (design §3 v3:
#: per-tier metrics are expanded as per_tier.<tier>.<name>).
METRIC_KEYS: tuple[str, ...] = (
    "per_tier.T1.recall",
    "per_tier.T1.precision",
    "per_tier.T2.recall",
    "per_tier.T2.precision",
    "per_tier.T3.recall",
    "per_tier.T3.precision",
    "overall_precision",
    "unmatched",
    "evidence_verifiable_rate",
    "n_findings",
)


# ---------------------------------------------------------------- containment


def _is_within(root: str, candidate: str) -> bool:
    """Component-level containment, same semantics as the tool sandbox
    (``os.path.commonpath([root, candidate]) == root``; never string prefixes,
    so ``/tmp/app-private`` cannot impersonate ``/tmp/app``)."""
    try:
        return os.path.commonpath([root, candidate]) == root
    except ValueError:
        return False


# ----------------------------------------------------------------- copy phase


def _copy_target(
    target_real: str, protected_roots: Sequence[str]
) -> tuple[str, str]:
    """Copy the (validated) target into a fresh temp dir.

    Returns ``(copy_root, tmp_parent)``; the caller removes ``tmp_parent``.

    - ``symlinks=True``: no dereferencing — a symlink pointing into labels is
      copied as a symlink and left for the tool layer's realpath gate.
    - Any *real* (non-link) entry whose realpath lies inside one of the
      ``protected_roots`` (the anti-laundering labels root plus the actual
      labels file location, S04) is excluded, so a target tree that
      physically contains labels is copied without them (design §5).
    """
    tmp_parent = tempfile.mkdtemp(prefix="security-agent-eval-")
    copy_root = os.path.join(tmp_parent, "target")

    def _ignore(dirpath: str, names: list[str]) -> set[str]:
        skipped: set[str] = set()
        for name in names:
            path = os.path.join(dirpath, name)
            if os.path.islink(path):
                continue  # kept as a link; blocked at access time if it
                # points into labels (tool layer realpath check)
            real = os.path.realpath(path)
            if any(_is_within(root, real) for root in protected_roots):
                skipped.add(name)
        return skipped

    shutil.copytree(target_real, copy_root, symlinks=True, ignore=_ignore)
    return copy_root, tmp_parent


# --------------------------------------------------------------- review phase


def _drive_review(
    copy_root: str,
    runs_dir: str | os.PathLike[str],
    model_factory: Optional[Callable[[], Any]],
    token_limit: Optional[int],
    labels_roots: Sequence[str],
) -> dict[str, Any]:
    """One independent review run over the copy (same flow as ``review``).

    ``token_limit`` is enforced exactly like the ``review`` subcommand
    (COR-01: BudgetHook in-loop + commit settlement); ``labels_roots`` are
    forwarded to the sandbox tools (S04: the actual labels location is
    protected too).

    Returns ``{"run_id", "status", "report_path"}`` — status "ok" with the
    placed report.json path on success, otherwise the failure reason
    ("budget_exceeded" / "agent_error") with ``report_path=None`` and the run
    directory retained for inspection.
    """
    # Lazy import: core.cli lazily imports this module for the eval command;
    # importing its helpers lazily here keeps the pair cycle-free.
    from .cli import _classify_failure, _read_work_findings, _review_instruction

    store = RunStore(base_dir=runs_dir)
    start = time.monotonic()
    try:
        model = model_factory() if model_factory is not None else None
        built = build_agent(
            copy_root,
            store,
            model=model,
            token_limit=token_limit,
            labels_root=tuple(labels_roots),
        )
        built.agent(_review_instruction(Path(copy_root)))

        usage = dict(built.agent.event_loop_metrics.accumulated_usage or {})
        store.commit(
            target=str(copy_root),
            findings=_read_work_findings(store.findings_work_path),
            config=built.config,
            usage=usage,
            elapsed_s=round(time.monotonic() - start, 3),
            budget={"totalTokens": built.token_limit},
        )
    except Exception as exc:
        reason, detail = _classify_failure(exc)
        try:
            store.log_event(
                {"type": "run_incomplete", "reason": reason, "detail": detail}
            )
        except Exception:  # pragma: no cover — diagnostics only
            pass
        return {"run_id": store.run_id, "status": reason, "report_path": None}
    return {
        "run_id": store.run_id,
        "status": "ok",
        "report_path": store.report_json_path,
    }


# -------------------------------------------------------------- scoring phase


def _score_run(
    report_path: Path, labels_path: Path, copy_root: str
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Score one successful run through the frozen score.py interface.

    Returns ``(metrics, None)`` or ``(None, error_detail)``.
    """
    cmd = [
        sys.executable,
        str(SCORE_SCRIPT),
        "--report", str(report_path),
        "--labels", str(labels_path),
        "--target", str(copy_root),
        "--json",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as exc:
        return None, f"could not invoke score.py: {exc}"
    if proc.returncode != 0:
        return None, f"score.py exited {proc.returncode}: {proc.stderr.strip()}"
    try:
        return json.loads(proc.stdout.strip()), None
    except json.JSONDecodeError as exc:
        return None, f"unparseable score.py output: {exc}"


# ------------------------------------------------------ aggregate (macro avg)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _flatten_metrics(metrics: Mapping[str, Any]) -> dict[str, Any]:
    """score.py metrics -> flat dict keyed by METRIC_KEYS names.

    A tier-level "N/A" propagates to both of that tier's metrics.
    """
    flat: dict[str, Any] = {}
    per_tier = metrics.get("per_tier") or {}
    for tier in ("T1", "T2", "T3"):
        cell = per_tier.get(tier)
        for name in ("recall", "precision"):
            flat[f"per_tier.{tier}.{name}"] = (
                cell.get(name) if isinstance(cell, dict) else cell
            )
    for name in (
        "overall_precision",
        "unmatched",
        "evidence_verifiable_rate",
        "n_findings",
    ):
        flat[name] = metrics.get(name)
    return flat


def _aggregate(per_run_metrics: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Macro average over successful runs (design §3 v3).

    Per metric: arithmetic mean of the runs with a numeric value; runs where
    the metric is "N/A"/"skipped" are skipped and ``n_contributing.<metric>``
    records how many runs took part; with zero contributors the aggregate
    value itself is "N/A". Never pooled counting.
    """
    flats = [_flatten_metrics(m) for m in per_run_metrics]
    aggregate: dict[str, Any] = {}
    n_contributing: dict[str, int] = {}
    for key in METRIC_KEYS:
        values = [flat[key] for flat in flats if _is_number(flat.get(key))]
        n_contributing[key] = len(values)
        aggregate[key] = sum(values) / len(values) if values else "N/A"
    aggregate["n_contributing"] = n_contributing
    return aggregate


# ---------------------------------------------------------------- consistency


def jaccard(a: set, b: set) -> float:
    """Jaccard similarity over finding-key sets.

    Empty-set rules (REQ-11): both empty -> 1.0; exactly one empty -> 0.0.
    """
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _load_score_module() -> Any:
    """Import the frozen score.py by path so the finding-key semantics
    (file normalisation, function, CWE group) are score.py's own, never a
    re-implementation that could drift."""
    spec = importlib.util.spec_from_file_location(
        "_security_agent_score", SCORE_SCRIPT
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _finding_key_set(
    report_path: Path, copy_root: str, score_mod: Any, cwe_to_group: Mapping
) -> set:
    """Deduped finding keys of one run, re-computed from its report.json."""
    report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    return {
        score_mod.finding_key(finding, str(copy_root), cwe_to_group)
        for finding in report.get("findings") or []
    }


# ------------------------------------------------------------------- artifacts


def _write_metrics(store: RunStore, payload: Mapping[str, Any]) -> Path:
    """Atomic placement of metrics.json (tmp write + fsync + os.rename),
    redacted like every other artifact."""
    payload = redact_obj(dict(payload))
    final_path = store.run_dir / "metrics.json"
    tmp_path = store.run_dir / "metrics.json.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    store.log_event({"type": "persisted", "path": str(final_path)})
    os.rename(tmp_path, final_path)
    return final_path


def _fmt(value: Any) -> str:
    return f"{value:.4f}" if _is_number(value) else str(value)


def _print_summary(
    store: RunStore, payload: Mapping[str, Any], metrics_path: Path
) -> None:
    cons = payload["consistency"]
    agg = payload["aggregate"]
    lines = [
        f"eval {store.run_id}: "
        f"{cons['n_valid']}/{cons['n_requested']} runs successful"
    ]
    lines += [
        f"  run {entry['run_id']}: {entry['status']}" for entry in payload["runs"]
    ]
    lines.append(
        "aggregate: "
        f"overall_precision={_fmt(agg['overall_precision'])} "
        f"evidence_verifiable_rate={_fmt(agg['evidence_verifiable_rate'])} "
        f"n_findings={_fmt(agg['n_findings'])}"
    )
    if cons["jaccard_pairs"]:
        values = ", ".join(_fmt(p["jaccard"]) for p in cons["jaccard_pairs"])
        lines.append(f"consistency jaccard: {values}")
    lines.append(f"metrics: {metrics_path}")
    print("\n".join(lines))


# --------------------------------------------------------------------- driver


#: Sentinel: "use cli.DEFAULT_TOKEN_LIMIT" (resolved lazily, cycle-free).
_TOKEN_LIMIT_DEFAULT: Any = object()


def run_eval(
    *,
    target: str | os.PathLike[str] | None = None,
    labels: str | os.PathLike[str] | None = None,
    consistency: int = 1,
    runs_dir: str | os.PathLike[str] = "runs",
    model_factory: Optional[Callable[[], Any]] = None,
    labels_root: str | os.PathLike[str] | None = None,
    token_limit: Optional[int] = _TOKEN_LIMIT_DEFAULT,
) -> int:
    """Run one evaluation; returns the process exit code (0 / 1 / 2).

    ``model_factory`` is the same testability seam as ``review``: called once
    per review run. ``labels_root`` overrides the anti-laundering root for
    tests; it defaults to the repo's ``eval/labels`` realpath. ``token_limit``
    is the per-review-run cumulative totalTokens budget (COR-01); it defaults
    to ``cli.DEFAULT_TOKEN_LIMIT`` and ``None`` disables the budget.
    """
    if token_limit is _TOKEN_LIMIT_DEFAULT:
        # Lazy import mirrors the module's cli<->evalrunner convention.
        from .cli import DEFAULT_TOKEN_LIMIT

        token_limit = DEFAULT_TOKEN_LIMIT
    labels_root_real = (
        os.path.realpath(os.fspath(labels_root))
        if labels_root is not None
        else DEFAULT_LABELS_ROOT
    )
    target_path = Path(target) if target is not None else DEFAULT_TARGET
    labels_path = Path(labels) if labels is not None else DEFAULT_LABELS

    # -- validation first: exit 2 and nothing is created (REQ-05 semantics) --
    if consistency < 1:
        print(
            f"error: --consistency must be >= 1, got {consistency}",
            file=sys.stderr,
        )
        return 2
    if not target_path.is_dir():
        print(
            f"error: target does not exist or is not a directory: {target_path}",
            file=sys.stderr,
        )
        return 2
    if not labels_path.is_file():
        print(f"error: labels file does not exist: {labels_path}", file=sys.stderr)
        return 2
    target_real = os.path.realpath(str(target_path))
    # Anti-laundering (INV-4, design §5): refuse to copy/review the labels
    # tree itself or anything inside it — checked before any copy or run.
    if _is_within(labels_root_real, target_real):
        print(
            "error: target resolves into the labels tree "
            f"({target_real} is within {labels_root_real}); "
            "refusing to copy or review it",
            file=sys.stderr,
        )
        return 2

    # S04: the *actual* labels file (parameter or default) is protected too:
    # its realpath and containing directory join the copy-exclusion roots and
    # are forwarded to the sandbox tools. The directory is only excluded from
    # the copy when it does not contain the target ([假设] a labels file next
    # to / above the target is a normal layout and must not empty the copy;
    # in that case the file itself is still excluded).
    labels_file_real = os.path.realpath(str(labels_path))
    labels_dir_real = os.path.dirname(labels_file_real)
    copy_protect_roots = [labels_root_real, labels_file_real]
    if not _is_within(labels_dir_real, target_real):
        copy_protect_roots.append(labels_dir_real)

    store = RunStore(base_dir=runs_dir)  # the eval's own run directory
    store.log_event(
        {
            "type": "eval_started",
            "target": target_real,
            "labels": str(labels_path),
            "n_requested": consistency,
        }
    )

    tmp_parent: Optional[str] = None
    try:
        copy_root, tmp_parent = _copy_target(target_real, copy_protect_roots)
        store.log_event({"type": "target_copied", "dst": copy_root})

        # S04: forward the labels locations to the sandbox tools. The labels
        # directory is used unless it contains the copy itself (which would
        # deny every read); then the labels file alone is protected.
        copy_real = os.path.realpath(copy_root)
        extra_root = (
            labels_dir_real
            if not _is_within(labels_dir_real, copy_real)
            else labels_file_real
        )
        tools_labels_roots = [labels_root_real]
        if extra_root not in tools_labels_roots:
            tools_labels_roots.append(extra_root)

        # -- N independent review runs over the same copy --
        entries = [
            _drive_review(
                copy_root, runs_dir, model_factory, token_limit, tools_labels_roots
            )
            for _ in range(consistency)
        ]

        # -- score every successful run (REQ-15: report.json must exist) --
        for entry in entries:
            entry["metrics"] = None
            if entry["status"] != "ok":
                continue
            metrics, error = _score_run(
                entry["report_path"], labels_path, copy_root
            )
            if error is not None:
                entry["status"] = "score_error"
                store.log_event(
                    {
                        "type": "score_failed",
                        "run_id": entry["run_id"],
                        "detail": error,
                    }
                )
                continue
            entry["metrics"] = metrics

        valid = [e for e in entries if e["status"] == "ok"]
        per_run_status = [e["status"] for e in entries]

        if not valid:
            store.log_event(
                {"type": "eval_incomplete", "reason": "no_successful_runs"}
            )
            print(
                f"eval {store.run_id} failed: 0/{consistency} runs completed "
                f"(statuses: {', '.join(per_run_status)}); "
                "no metrics.json written",
                file=sys.stderr,
            )
            return 1

        # -- consistency: pairwise Jaccard over score.py's finding keys --
        score_mod = _load_score_module()
        cwe_to_group = score_mod.load_cwe_to_group(str(SCORE_SCRIPT.parent))
        key_sets = {
            e["run_id"]: _finding_key_set(
                e["report_path"], copy_root, score_mod, cwe_to_group
            )
            for e in valid
        }
        jaccard_pairs = [
            {
                "run_a": a["run_id"],
                "run_b": b["run_id"],
                "jaccard": jaccard(key_sets[a["run_id"]], key_sets[b["run_id"]]),
            }
            for i, a in enumerate(valid)
            for b in valid[i + 1 :]
        ]

        payload = {
            "runs": [
                {
                    "run_id": e["run_id"],
                    "status": e["status"],
                    "metrics": e["metrics"],
                }
                for e in entries
            ],
            "aggregate": _aggregate([e["metrics"] for e in valid]),
            "consistency": {
                "n_requested": consistency,
                "n_valid": len(valid),
                "per_run_status": per_run_status,
                "jaccard_pairs": jaccard_pairs,
            },
        }
        metrics_path = _write_metrics(store, payload)
        # COR-08: metrics.json is placed; summary-output failures (closed
        # pipe etc.) must not turn a completed eval into a non-zero exit.
        try:
            _print_summary(store, payload, metrics_path)
            sys.stdout.flush()
        except Exception:  # BrokenPipeError and friends: swallowed by design
            pass
        return 0
    finally:
        if tmp_parent is not None:
            shutil.rmtree(tmp_parent, ignore_errors=True)
