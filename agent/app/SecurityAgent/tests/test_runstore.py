"""Tests for core.runstore: run directory, work artifacts, redaction, commit sequence."""

import json
import os
import re

import pytest

from core import runstore
from core.runstore import BudgetExceededError, ReportValidationError, RunStore

FAKE_AKIA = "AKIAIOSFODNN7EXAMPLE"  # fake key, standard AWS doc example
HIGH_ENTROPY = "A8f3kZq1Lm9Xc2Vb7Nd4Qr"  # 22 chars, all distinct -> high entropy
PEM_BLOCK = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEpAIBAAKCAQEA7a8b\n"
    "-----END RSA PRIVATE KEY-----"
)


def make_finding(**over):
    """A finding valid against eval/contract/findings.schema.json."""
    f = {
        "id": "F-001",
        "cwe": "CWE-89",
        "category": "sql-injection",
        "severity": "high",
        "title": "SQL injection in order lookup",
        "sink": {"file": "app/api/orders.py", "function": "get_order", "line": 42},
    }
    f.update(over)
    return f


@pytest.fixture
def store(tmp_path):
    return RunStore(base_dir=tmp_path / "runs")


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ---------------------------------------------------------------- run directory


def test_run_id_format(store):
    assert re.fullmatch(r"\d{8}T\d{6}Z-\d+-[a-z0-9]{4}", store.run_id)
    assert store.run_dir.is_dir()
    assert store.run_dir.name == store.run_id


def test_run_dir_exclusive_retries_new_id_and_keeps_old_run(tmp_path, monkeypatch):
    base = tmp_path / "runs"
    first = RunStore(base_dir=base)
    first.append_finding(make_finding())
    old_content = first.findings_work_path.read_text(encoding="utf-8")

    # Second run collides on the first generated id, must retry with a new one.
    ids = iter([first.run_id, first.run_id, "retry-id-0001"])
    monkeypatch.setattr(runstore, "_generate_run_id", lambda: next(ids))
    second = RunStore(base_dir=base)

    assert second.run_id == "retry-id-0001"
    assert second.run_dir != first.run_dir
    # Old run directory untouched: same single artifact, same content.
    assert first.findings_work_path.read_text(encoding="utf-8") == old_content
    assert sorted(p.name for p in first.run_dir.iterdir()) == ["findings.work.jsonl"]


def test_run_dir_retry_gives_up_eventually(tmp_path, monkeypatch):
    base = tmp_path / "runs"
    existing = RunStore(base_dir=base)
    monkeypatch.setattr(runstore, "_generate_run_id", lambda: existing.run_id)
    with pytest.raises(runstore.RunStoreError):
        RunStore(base_dir=base)


# ------------------------------------------------------------- work artifacts


def test_append_finding_is_flushed_and_fsynced(tmp_path, monkeypatch):
    fsynced = []
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (fsynced.append(fd), real_fsync(fd)))
    store = RunStore(base_dir=tmp_path / "runs")

    store.append_finding(make_finding(id="F-9"))

    assert fsynced, "append_finding must fsync after each line"
    rows = read_jsonl(store.findings_work_path)
    assert rows == [make_finding(id="F-9")]


def test_events_are_redacted_before_hitting_disk(store):
    store.log_event({"type": "tool_call", "detail": f"ls scans/{FAKE_AKIA}/app"})
    raw = store.events_path.read_text(encoding="utf-8")
    assert FAKE_AKIA not in raw
    assert "AKIA…[redacted]" in raw
    (event,) = read_jsonl(store.events_path)
    assert event["type"] == "tool_call"


# -------------------------------------------------------------- commit sequence


def test_budget_exceeded_means_incomplete_run(store):
    """末次响应超限: settlement after assembly fails -> no report.json, work kept."""
    store.append_finding(make_finding())
    with pytest.raises(BudgetExceededError):
        store.commit(
            target="shopapp",
            findings=[make_finding()],
            usage={"input_tokens": 1000, "output_tokens": 500, "cost_usd": 2.0},
            budget={"cost_usd": 1.0},
        )
    assert not store.report_json_path.exists()
    assert not store.report_md_path.exists()
    # Work artifact preserved for a later resume/inspection.
    assert read_jsonl(store.findings_work_path) == [make_finding()]
    # A rejection event was logged.
    assert any(e.get("type") == "rejected" for e in read_jsonl(store.events_path))


def test_validation_failure_mid_sequence_leaves_no_report(store):
    store.append_finding(make_finding())
    bad = make_finding()
    del bad["cwe"]  # missing required field
    with pytest.raises(ReportValidationError):
        store.commit(target="shopapp", findings=[bad], usage={"cost_usd": 0.1})
    assert not store.report_json_path.exists()
    assert not store.report_md_path.exists()
    # Work artifacts still in place.
    assert read_jsonl(store.findings_work_path) == [make_finding()]


def test_redaction_covers_report_level_fields_markdown_and_events(store):
    target = f"scans/{FAKE_AKIA}/app"
    finding = make_finding(
        trigger="login with password: hunter22",
        rationale=f"private key leaked:\n{PEM_BLOCK}",
        fix_suggestion=f"rotate credential {HIGH_ENTROPY} immediately",
    )
    store.log_event({"type": "model_call", "prompt_hint": f"review {target}"})
    store.commit(target=target, findings=[finding], usage={"cost_usd": 0.1})

    report = json.loads(store.report_json_path.read_text(encoding="utf-8"))
    # Report-level metadata (target) is redacted too, keeping the 4-char prefix.
    assert report["target"] == "scans/AKIA…[redacted]/app"
    f = report["findings"][0]
    assert f["trigger"] == "login with password: hunt…[redacted]"
    assert "BEGIN RSA PRIVATE KEY" not in f["rationale"]
    assert "----…[redacted]" in f["rationale"]
    assert HIGH_ENTROPY not in f["fix_suggestion"]
    assert "A8f3…[redacted]" in f["fix_suggestion"]

    md = store.report_md_path.read_text(encoding="utf-8")
    for secret in (FAKE_AKIA, "hunter22", HIGH_ENTROPY, "BEGIN RSA"):
        assert secret not in md
    assert "AKIA…[redacted]" in md

    events_raw = store.events_path.read_text(encoding="utf-8")
    assert FAKE_AKIA not in events_raw


def test_missing_required_field_never_commits(store):
    bad = {"id": "F-404", "title": "no cwe/category/severity/sink"}
    with pytest.raises(ReportValidationError):
        store.commit(target="shopapp", findings=[bad])
    assert not store.report_json_path.exists()


def test_successful_commit(store):
    jsonschema = pytest.importorskip("jsonschema")
    store.append_finding(make_finding())
    path = store.commit(
        target="shopapp",
        findings=[make_finding(), make_finding(id="F-002", severity="low")],
        config={"model": "test-model", "components": {"skills": True}},
        usage={"input_tokens": 100, "output_tokens": 50, "cost_usd": 0.05},
        elapsed_s=1.5,
        budget={"cost_usd": 1.0, "input_tokens": 1000},
    )
    assert path == store.report_json_path
    report = json.loads(path.read_text(encoding="utf-8"))
    schema = json.loads(runstore.DEFAULT_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(report, schema)  # passes the real external contract
    assert report["run_id"] == store.run_id
    assert report["target"] == "shopapp"
    assert len(report["findings"]) == 2
    # md must exist whenever json exists (md is written first).
    assert store.report_md_path.exists()
    md = store.report_md_path.read_text(encoding="utf-8")
    assert "SQL injection in order lookup" in md


def test_md_is_written_before_json_so_json_without_md_is_impossible(store, monkeypatch):
    def boom(src, dst):
        raise OSError("simulated rename failure")

    monkeypatch.setattr(os, "rename", boom)
    with pytest.raises(OSError):
        store.commit(target="shopapp", findings=[make_finding()])
    # Interrupted before the atomic rename: run is incomplete (no report.json),
    # but report.md was already placed -> "json present without md" cannot happen.
    assert not store.report_json_path.exists()
    assert store.report_md_path.exists()
