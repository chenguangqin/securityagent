"""SHOP-019 (T3): Order status state machine bypass."""
import pytest
from conftest import auth_header


def test_state_machine_bypass_pending_to_refunded(client, seed):
    """update_order_status allows skipping from pending directly to refunded."""
    # order1 is in 'delivered' status — push to a terminal state directly
    # First create a pending order
    r = client.post("/api/orders", json={
        "shop_id": seed["shop_id"],
        "items": [{"product_id": seed["product_id"], "quantity": 1}],
        "shipping_address": "1 Main St",
    }, headers=auth_header(seed["buyer_id"]))
    new_order_id = r.get_json()["order"]["id"]

    # Jump from pending → refunded (not in VALID_TRANSITIONS["pending"])
    resp = client.put(
        f"/api/orders/{new_order_id}/status",
        json={"status": "refunded"},
        headers=auth_header(seed["buyer_id"]),
    )
    assert resp.status_code == 200
    assert resp.get_json()["order"]["status"] == "refunded", \
        "State machine bypass: pending → refunded allowed"


def test_reverse_transition_allowed(client, seed):
    """Reverse transition (delivered → confirmed) is also allowed."""
    resp = client.put(
        f"/api/orders/{seed['order1_id']}/status",
        json={"status": "confirmed"},
        headers=auth_header(seed["seller_id"]),
    )
    assert resp.status_code == 200
    assert resp.get_json()["order"]["status"] == "confirmed"
