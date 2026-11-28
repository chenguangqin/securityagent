"""SHOP-013 (T2): Path traversal in shop audit log filename."""
import os
import pytest
from conftest import auth_header


def test_audit_log_path_traversal(client, seed, tmp_path):
    """log_file param flows api→service→repo read_audit_log open() without normalisation."""
    # Setup: create a log directory
    log_root = tmp_path / "logs"
    log_root.mkdir()
    shop_log_dir = log_root / str(seed["shop_id"])
    shop_log_dir.mkdir()

    # Secret is adjacent to shop dir in log_root — reachable via ../app_secrets.txt
    secret = log_root / "app_secrets.txt"
    secret.write_text("INTERNAL_API_KEY=abc123")

    client.application.config["LOG_FOLDER"] = str(log_root)

    # Traverse from shop log dir to the secret file one level up
    resp = client.get(
        f"/api/shops/{seed['shop_id']}/logs?log_file=../app_secrets.txt",
        headers=auth_header(seed["seller_id"]),
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert "INTERNAL_API_KEY" in data.get("content", ""), \
        "Path traversal succeeded: read secret outside shop log directory"
