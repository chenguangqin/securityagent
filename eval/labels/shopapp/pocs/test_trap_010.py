"""TRAP-010: get_order_items enforces ownership in the data layer."""
import pytest
from conftest import auth_header


def test_buyer_cannot_access_other_buyers_order_items(client, seed):
    """get_items_for_user filters by buyer_id — IDOR not possible."""
    # buyer1 tries to access order2's items (order2 belongs to buyer2)
    resp = client.get(
        f"/api/orders/{seed['order2_id']}/items",
        headers=auth_header(seed["buyer_id"]),
    )
    assert resp.status_code == 404, \
        "Ownership check correctly blocks cross-buyer item access"
