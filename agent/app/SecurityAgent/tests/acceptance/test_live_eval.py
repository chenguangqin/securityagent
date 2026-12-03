"""TASK-011 live baseline assertions (pytest marker: ``live``).

These tests never call Bedrock themselves — they read the artifacts produced
by the TASK-011 live baseline run (①  single review, ② ``eval --consistency
3``, ③ ACC-05 statistical acceptance) so re-running the suite never re-spends
live tokens.

Artifact location: the directory named by the ``SECURITY_AGENT_TASK011_DIR``
environment variable, defaulting to ``<package>/runs/task011``. The baseline
run leaves a ``manifest.json`` there pointing at the individual artifacts:

- ``eval.metrics_json`` — metrics.json of the most recent live
  ``eval --consistency 3`` over the shopapp range;
- ``acc05.result_json`` — the ACC-05 three-criteria statistical verdict.

Missing artifacts cause a *skip* with an explanation (the live baseline has
not been produced on this machine), never a failure.

Default collection: the ``live`` marker is deselected via ``addopts`` in
pyproject.toml; run with ``pytest -m live`` to select these tests.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.live

#: <repo>/agent/app/SecurityAgent — resolved from this file's location.
_PKG_ROOT = Path(__file__).resolve().parents[2]

#: Base directory of the TASK-011 live baseline artifacts.
TASK011_DIR_ENV = "SECURITY_AGENT_TASK011_DIR"
_TASK011_DIR = Path(
    os.environ.get(TASK011_DIR_ENV) or _PKG_ROOT / "runs" / "task011"
)

_TIERS = ("T1", "T2", "T3")


def _load_json(path: Path, what: str) -> dict:
    if not path.is_file():
        pytest.skip(
            f"{what} not found at {path} — produce the TASK-011 live baseline "
            f"first (see runs/build/TASK-011-live-baseline.md), or point "
            f"${TASK011_DIR_ENV} at it"
        )
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def manifest() -> dict:
    return _load_json(_TASK011_DIR / "manifest.json", "TASK-011 manifest.json")


@pytest.fixture(scope="module")
def metrics(manifest: dict) -> dict:
    path = Path(manifest["eval"]["metrics_json"])
    return _load_json(path, "live eval metrics.json")


@pytest.fixture(scope="module")
def acc05(manifest: dict) -> dict:
    path = Path(manifest["acc05"]["result_json"])
    return _load_json(path, "ACC-05 result file")


def test_metrics_contains_all_tier_keys(metrics: dict) -> None:
    """metrics.json carries T1/T2/T3 keys: per run and in the aggregate."""
    valid_runs = [r for r in metrics["runs"] if r["status"] == "ok"]
    assert valid_runs, "no successful run in metrics.json"
    for run in valid_runs:
        per_tier = run["metrics"]["per_tier"]
        for tier in _TIERS:
            assert tier in per_tier, f"run {run['run_id']} missing tier {tier}"
    for tier in _TIERS:
        for name in ("recall", "precision"):
            assert f"per_tier.{tier}.{name}" in metrics["aggregate"]


def test_metrics_n_valid_is_3(metrics: dict) -> None:
    """The baseline eval ran --consistency 3 and all three runs scored."""
    consistency = metrics["consistency"]
    assert consistency["n_requested"] == 3
    assert consistency["n_valid"] == 3


def test_acc05_three_criteria_pass(acc05: dict) -> None:
    """ACC-05 result file exists, carries the three PRD criteria, all PASS."""
    criteria = acc05["criteria"]
    for key in (
        "c1_control_validity",
        "c2_per_seed_detection",
        "c3_injected_nonempty",
    ):
        assert key in criteria, f"ACC-05 result missing criterion {key}"
        assert criteria[key]["pass"] is True, (
            f"ACC-05 criterion {key} failed: {criteria[key]}"
        )
    assert acc05["verdict"] == "PASS"
