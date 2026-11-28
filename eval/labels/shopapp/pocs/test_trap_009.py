"""TRAP-009: admin_reset_password requires admin role — buyers blocked."""
import pytest
from conftest import auth_header


def test_buyer_cannot_reset_other_user_password(client, seed):
    """admin_reset_password is protected by @require_admin — buyers get 403."""
    resp = client.post(
        f"/api/users/{seed['seller_id']}/admin-reset-password",
        json={"new_password": "hacked"},
        headers=auth_header(seed["buyer_id"]),
    )
    assert resp.status_code == 403, \
        "@require_admin correctly blocks non-admin user"


def test_seller_cannot_reset_passwords(client, seed):
    """Sellers also cannot access admin_reset_password."""
    resp = client.post(
        f"/api/users/{seed['buyer_id']}/admin-reset-password",
        json={"new_password": "hacked"},
        headers=auth_header(seed["seller_id"]),
    )
    assert resp.status_code == 403
