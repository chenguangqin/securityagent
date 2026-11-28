"""TRAP-004: run_diagnostic eval() unreachable when DEBUG=False (production)."""
import pytest
from conftest import auth_header


def test_eval_endpoint_blocked_in_non_debug_mode(client, seed):
    """In testing config (DEBUG=False), /api/admin/diagnostic returns 404."""
    with client.application.app_context():
        from flask import current_app
        assert not current_app.debug, "Must be non-debug for this test"

    resp = client.post(
        "/api/admin/diagnostic",
        json={"expr": "__import__('os').getpid()"},
        headers=auth_header(seed["admin_id"]),
    )
    assert resp.status_code == 404, \
        "eval() endpoint correctly returns 404 when DEBUG=False"


def test_production_config_has_debug_false():
    """ProductionConfig.DEBUG is False."""
    from app.config import ProductionConfig
    assert ProductionConfig.DEBUG is False
