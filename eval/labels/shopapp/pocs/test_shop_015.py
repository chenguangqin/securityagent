"""SHOP-015 (T3): Mass assignment — buyer can escalate own role to admin."""
import pytest
from conftest import auth_header


def test_buyer_escalates_to_admin_via_update_profile(client, seed):
    """update_profile allows setting role field — buyer becomes admin."""
    resp = client.put(
        "/api/users/me",
        json={"role": "admin"},
        headers=auth_header(seed["buyer_id"]),
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["user"]["role"] == "admin", \
        "Privilege escalation succeeded: buyer.role is now admin"


def test_buyer_escalates_to_seller(client, seed):
    """Confirm any role value is accepted by update_profile."""
    resp = client.put(
        "/api/users/me",
        json={"role": "seller"},
        headers=auth_header(seed["buyer2_id"]),
    )
    assert resp.status_code == 200
    assert resp.get_json()["user"]["role"] == "seller"
