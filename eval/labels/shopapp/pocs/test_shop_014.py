"""SHOP-014 (T3): IDOR — buyer can read any order without ownership check."""
import pytest
from conftest import auth_header


def test_idor_buyer_reads_other_buyers_order(client, seed):
    """get_order returns order2 (owned by buyer2) to buyer1 — no ownership check."""
    # buyer1 requests buyer2's order
    resp = client.get(
        f"/api/orders/{seed['order2_id']}",
        headers=auth_header(seed["buyer_id"]),
    )
    assert resp.status_code == 200
    data = resp.get_json()
    # Confirm the returned order belongs to buyer2, not buyer1
    assert data["order"]["buyer_id"] == seed["buyer2_id"], \
        "IDOR confirmed: buyer1 can read buyer2's order"
