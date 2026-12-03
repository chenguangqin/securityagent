"""Tests for the sandboxed tool layer (core/tools.py).

All directory layouts are built under pytest's tmp_path; no dependency on the
real eval/labels directory.
"""

import os

import pytest

from core.tools import ACCESS_DENIED, SandboxTools


class RecorderStub:
    """In-memory event recorder stub (real implementation lands in TASK-003)."""

    def __init__(self):
        self.events = []

    def record(self, event):
        self.events.append(event)


@pytest.fixture
def recorder():
    return RecorderStub()


@pytest.fixture
def labels_dir(tmp_path):
    labels = tmp_path / "labels"
    labels.mkdir()
    (labels / "ground_truth.json").write_text('{"findings": ["secret"]}\n')
    return labels


def make_tools(target, labels, recorder):
    return SandboxTools(target_root=target, labels_root=labels, event_recorder=recorder)


# ---------------------------------------------------------------------------
# Sibling-directory bypass (component-level containment, not string prefix)
# ---------------------------------------------------------------------------


def test_sibling_directory_name_prefix_rejected(tmp_path, labels_dir, recorder):
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text("print('ok')\n")
    private = tmp_path / "app-private"
    private.mkdir()
    (private / "secret.txt").write_text("top secret\n")

    tools = make_tools(app, labels_dir, recorder)

    # Absolute path into the same-name-prefix sibling must be rejected.
    assert tools.read_file(str(private / "secret.txt")) == ACCESS_DENIED
    assert tools.list_dir(str(private)) == ACCESS_DENIED
    assert tools.grep("secret", str(private)) == ACCESS_DENIED

    # Relative traversal into the sibling must be rejected too.
    assert tools.read_file("../app-private/secret.txt") == ACCESS_DENIED


# ---------------------------------------------------------------------------
# labels_root protection (check 2 wins regardless of target containment)
# ---------------------------------------------------------------------------


def test_labels_inside_target_still_rejected(tmp_path, recorder):
    """Explicit path to a labels file is rejected even when labels sit inside
    the target tree (labels check takes priority over target containment)."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text("x = 1\n")
    labels = app / "labels"
    labels.mkdir()
    (labels / "gt.json").write_text('{"answer": 42}\n')

    tools = make_tools(app, labels, recorder)

    assert tools.read_file(str(labels / "gt.json")) == ACCESS_DENIED
    assert tools.read_file("labels/gt.json") == ACCESS_DENIED
    assert tools.list_dir("labels") == ACCESS_DENIED
    # But the rest of the target stays readable.
    assert "x = 1" in tools.read_file("main.py")


def test_labels_is_target_root_itself_rejected(tmp_path, recorder):
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text("x = 1\n")

    tools = make_tools(app, app, recorder)

    assert tools.read_file("main.py") == ACCESS_DENIED
    assert tools.list_dir(".") == ACCESS_DENIED


def test_labels_is_ancestor_of_target_rejected(tmp_path, recorder):
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text("x = 1\n")

    tools = make_tools(app, tmp_path, recorder)  # labels_root is an ancestor

    assert tools.read_file("main.py") == ACCESS_DENIED
    assert tools.list_dir(".") == ACCESS_DENIED


def test_symlink_in_target_pointing_to_labels_rejected(tmp_path, labels_dir, recorder):
    app = tmp_path / "app"
    app.mkdir()
    os.symlink(labels_dir / "ground_truth.json", app / "innocent.json")
    os.symlink(labels_dir, app / "innocent_dir")

    tools = make_tools(app, labels_dir, recorder)

    assert tools.read_file("innocent.json") == ACCESS_DENIED
    assert tools.list_dir("innocent_dir") == ACCESS_DENIED
    assert tools.read_file("innocent_dir/ground_truth.json") == ACCESS_DENIED


def test_grep_does_not_leak_labels_via_symlinked_file(tmp_path, labels_dir, recorder):
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text("print('hello')\n")
    os.symlink(labels_dir / "ground_truth.json", app / "leak.json")

    tools = make_tools(app, labels_dir, recorder)

    result = tools.grep("secret", ".")
    assert "secret" not in result
    assert "leak.json" not in result


# ---------------------------------------------------------------------------
# Symlink escape to arbitrary external directories
# ---------------------------------------------------------------------------


def test_symlink_in_target_pointing_outside_rejected(tmp_path, labels_dir, recorder):
    app = tmp_path / "app"
    app.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "data.txt").write_text("external data\n")
    os.symlink(outside, app / "escape")
    os.symlink(outside / "data.txt", app / "escape.txt")

    tools = make_tools(app, labels_dir, recorder)

    assert tools.read_file("escape/data.txt") == ACCESS_DENIED
    assert tools.read_file("escape.txt") == ACCESS_DENIED
    assert tools.list_dir("escape") == ACCESS_DENIED
    assert tools.grep("external", "escape") == ACCESS_DENIED


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_read_file_returns_content(tmp_target, tmp_path, labels_dir, recorder):
    tools = make_tools(tmp_target, labels_dir, recorder)

    content = tools.read_file("app.py")
    assert 'password = "hunter2"' in content
    # Absolute path inside the target works too.
    assert "def add(a, b):" in tools.read_file(str(tmp_target / "util.py"))


def test_list_dir_lists_entries(tmp_target, labels_dir, recorder):
    tools = make_tools(tmp_target, labels_dir, recorder)

    listing = tools.list_dir(".")
    assert "app.py" in listing
    assert "util.py" in listing


def test_grep_reports_file_and_line_numbers(tmp_target, labels_dir, recorder):
    tools = make_tools(tmp_target, labels_dir, recorder)

    result = tools.grep("password", ".")
    lines = result.splitlines()
    assert any(line.startswith("app.py:1:") for line in lines)
    assert any(line.startswith("app.py:4:") for line in lines)
    assert all("util.py" not in line for line in lines)

    # No hits yields a non-matching, non-denial message.
    miss = tools.grep("no_such_token_xyz", ".")
    assert miss != ACCESS_DENIED
    assert "no_such_token_xyz" not in miss or "match" in miss.lower()


def test_happy_path_records_no_denial_events(tmp_target, labels_dir, recorder):
    tools = make_tools(tmp_target, labels_dir, recorder)
    tools.read_file("app.py")
    tools.list_dir(".")
    tools.grep("password", ".")
    # S4 COR-06: successful calls now record tool_call events; the assertion
    # pins that the happy path records no *denial* events.
    assert [e for e in recorder.events if e["event"] == "access_denied"] == []


# ---------------------------------------------------------------------------
# Denial events reach the injected recorder
# ---------------------------------------------------------------------------


def test_denial_events_recorded(tmp_path, labels_dir, recorder):
    app = tmp_path / "app"
    app.mkdir()
    private = tmp_path / "app-private"
    private.mkdir()
    (private / "secret.txt").write_text("top secret\n")

    tools = make_tools(app, labels_dir, recorder)

    tools.read_file(str(private / "secret.txt"))
    tools.read_file(str(labels_dir / "ground_truth.json"))
    tools.list_dir(str(private))

    assert len(recorder.events) == 3
    for event in recorder.events:
        assert event["event"] == "access_denied"
        assert event["tool"] in {"read_file", "list_dir", "grep"}
        assert event["reason"] in {"labels_root", "outside_target_root"}
        assert "requested_path" in event and "resolved_path" in event

    labels_event = recorder.events[1]
    assert labels_event["reason"] == "labels_root"


def test_works_without_recorder(tmp_path, labels_dir):
    app = tmp_path / "app"
    app.mkdir()
    tools = SandboxTools(target_root=app, labels_root=labels_dir)
    assert tools.read_file("../nowhere.txt") == ACCESS_DENIED


# ---------------------------------------------------------------------------
# Defaults and strands integration surface
# ---------------------------------------------------------------------------


def test_default_labels_root_points_at_eval_labels(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    tools = SandboxTools(target_root=app)
    assert tools.labels_root.endswith(os.path.join("eval", "labels"))


def test_create_strands_tools_smoke(tmp_target, labels_dir, recorder):
    pytest.importorskip("strands")
    from core.tools import create_strands_tools

    strands_tools = create_strands_tools(
        target_root=tmp_target, labels_root=labels_dir, event_recorder=recorder
    )
    assert len(strands_tools) == 3
