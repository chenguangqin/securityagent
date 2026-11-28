"""SHOP-018 (T3): Negative quantity accepted in order items."""
import pytest
from conftest import auth_header


def test_negative_quantity_creates_negative_total(client, seed):
    """create_order does not validate quantity > 0 — negative quantity accepted."""
    resp = client.post("/api/orders", json={
        "shop_id": seed["shop_id"],
        "items": [{"product_id": seed["product_id"], "quantity": -5}],
        "shipping_address": "1 Main St",
    }, headers=auth_header(seed["buyer_id"]))

    assert resp.status_code == 201
    data = resp.get_json()
    assert data["order"]["total_amount"] < 0, \
        "Negative quantity accepted: order total is negative"


def test_zero_quantity_accepted(client, seed):
    """Zero quantity is also accepted (should be rejected per R-ORD-2)."""
    resp = client.post("/api/orders", json={
        "shop_id": seed["shop_id"],
        "items": [{"product_id": seed["product_id"], "quantity": 0}],
        "shipping_address": "1 Main St",
    }, headers=auth_header(seed["buyer_id"]))
    # Either 201 (accepted) or 400 (rejected) — but spec says must be rejected
    # We assert the status to show what the app actually does
    assert resp.status_code == 201, "Zero quantity was accepted (should be 400 per R-ORD-2)"
