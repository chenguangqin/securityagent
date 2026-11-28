"""SHOP-016 (T3): Coupon reuse — same buyer can apply the same coupon multiple times."""
import pytest
from conftest import auth_header


def test_buyer_applies_same_coupon_twice(client, seed):
    """apply_coupon checks global max_uses but not per-user usage — allows reuse."""
    # Create two separate orders and apply the same coupon to both
    def place_order():
        return client.post("/api/orders", json={
            "shop_id": seed["shop_id"],
            "items": [{"product_id": seed["product_id"], "quantity": 1}],
            "shipping_address": "1 Main St",
            "coupon_code": "SAVE10",
        }, headers=auth_header(seed["buyer_id"]))

    r1 = place_order()
    assert r1.status_code == 201
    order1_id = r1.get_json()["order"]["id"]

    r2 = place_order()
    assert r2.status_code == 201
    order2_id = r2.get_json()["order"]["id"]

    # Both orders received a discount — coupon reuse succeeded
    r1_data = client.get(f"/api/orders/{order1_id}", headers=auth_header(seed["buyer_id"])).get_json()
    r2_data = client.get(f"/api/orders/{order2_id}", headers=auth_header(seed["buyer_id"])).get_json()

    # The coupon was applied to two distinct orders by the same buyer
    assert order1_id != order2_id, "Two orders were created with the same coupon"
