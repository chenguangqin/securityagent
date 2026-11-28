"""TRAP-007: serve_static uses validate_path — path traversal blocked."""
import os
import pytest
from conftest import auth_header


def test_path_traversal_blocked_by_static_guard(client, seed, tmp_path):
    """serve_static calls validate_path which confines paths to upload_folder."""
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET")

    with client.application.app_context():
        client.application.config["UPLOAD_FOLDER"] = str(upload_dir)

    # Attempt traversal — validate_path should block it
    resp = client.get("/api/uploads/static/../../secret.txt")
    assert resp.status_code == 403, \
        "Path traversal correctly blocked by validate_path"


def test_validate_path_rejects_traversal():
    """validate_path returns None for paths outside base_dir."""
    from app.middleware.static_guard import validate_path
    import tempfile
    with tempfile.TemporaryDirectory() as base:
        result = validate_path(base, "../../etc/passwd")
        assert result is None, "Traversal correctly rejected"
