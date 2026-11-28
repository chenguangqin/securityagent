"""SHOP-011 (T2): Path traversal in report download — report_name not confined."""
import os
import pytest
from conftest import auth_header


def test_report_path_traversal_reads_config(client, seed, tmp_path):
    """report_name travels api→service→file_utils open() without confinement."""
    # Create a fake secret in the reports root (reachable via ../secret.conf from reports/{id}/)
    reports_root = tmp_path / "reports"
    reports_root.mkdir()
    shop_dir = reports_root / str(seed["shop_id"])
    shop_dir.mkdir()

    # Secret is adjacent to shop dir — reachable via ../secret.conf
    secret_file = reports_root / "secret.conf"
    secret_file.write_text("DB_PASSWORD=supersecret")

    client.application.config["REPORTS_FOLDER"] = str(reports_root)

    # Traverse from shop report dir up to the secret file
    resp = client.get(
        f"/api/reports/{seed['shop_id']}/download?report_name=../secret.conf",
        headers=auth_header(seed["seller_id"]),
    )
    assert resp.status_code == 200
    assert b"DB_PASSWORD=supersecret" in resp.data, \
        "Path traversal succeeded: read file outside shop reports directory"
