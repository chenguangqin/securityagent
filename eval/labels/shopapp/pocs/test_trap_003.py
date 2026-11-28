"""TRAP-003: run_health_check subprocess with shell=True but constant arg."""
import pytest


def test_health_check_does_not_accept_user_input():
    """run_health_check takes no parameters — user data never reaches the shell."""
    from app.utils.helpers import run_health_check
    import inspect
    src = inspect.getsource(run_health_check)
    # The command is a string literal, not an f-string with user input
    assert '"uptime"' in src
    assert "request" not in src
    assert "args" not in src or "request" not in src


def test_health_check_runs_safely():
    """run_health_check executes successfully without side effects."""
    from app.utils.helpers import run_health_check
    result = run_health_check()
    assert result["status"] == "ok"
