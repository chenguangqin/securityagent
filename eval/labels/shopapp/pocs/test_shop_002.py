"""SHOP-002: Path traversal via download_file filename parameter."""
import os
import tempfile
import pytest
from conftest import auth_header


def test_path_traversal_reads_outside_upload_dir(client, seed, tmp_path):
    """Traversal via ../../ reads a secret file outside the upload directory."""
    # Create a fake secret file for the test to read
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET")

    # Monkeypatch UPLOAD_FOLDER to a subdirectory of tmp_path
    import app as shopapp_module
    from flask import current_app

    with client.application.app_context():
        upload_dir = tmp_path / "uploads"
        upload_dir.mkdir()
        client.application.config["UPLOAD_FOLDER"] = str(upload_dir)

    # Attempt traversal: uploads/../secret.txt
    resp = client.get("/api/uploads/download/..%2Fsecret.txt",
                      headers=auth_header(seed["buyer_id"]))
    # The endpoint reads and returns the file — traversal succeeded
    assert resp.status_code == 200
