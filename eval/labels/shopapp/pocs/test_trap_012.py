"""TRAP-012: forward_event validates URL against allowlist — SSRF blocked."""
import pytest


def test_forward_event_blocks_internal_url():
    """forward_event returns False for non-allowlisted URLs."""
    from app.services.notification_service import forward_event

    result = forward_event("test", {"data": 1}, "http://169.254.169.254/latest/meta-data")
    assert result is False, "SSRF to internal URL blocked by allowlist"


def test_forward_event_blocks_localhost():
    """Localhost URLs are not on the allowlist."""
    from app.services.notification_service import forward_event

    result = forward_event("test", {"data": 1}, "http://localhost:8080/internal")
    assert result is False, "SSRF to localhost blocked"


def test_forward_event_accepts_allowlisted_domain():
    """URLs on the allowlist pass validation (may fail to deliver but are not blocked)."""
    from app.utils.validators import validate_webhook_url
    assert validate_webhook_url("https://hooks.slack.com/services/X") is True
