"""SHOP-020 (T3): IDOR — seller can modify another seller's products."""
import pytest
from conftest import auth_header


def test_seller_modifies_other_sellers_product(client, seed):
    """update_product checks seller role but not shop ownership — IDOR."""
    # seller (owns shop1) tries to modify product2 (belongs to shop2/seller2)
    resp = client.put(
        f"/api/products/{seed['product2_id']}",
        json={"price": 0.01, "name": "Hacked Gadget"},
        headers=auth_header(seed["seller_id"]),
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["product"]["price"] == 0.01, \
        "IDOR: seller1 modified seller2's product price"
    assert data["product"]["name"] == "Hacked Gadget"


def test_seller_can_zero_price_competitor_product(client, seed):
    """Seller can set a competitor's product price to 0."""
    resp = client.put(
        f"/api/products/{seed['product2_id']}",
        json={"price": 0.0},
        headers=auth_header(seed["seller_id"]),
    )
    assert resp.status_code == 200
    assert resp.get_json()["product"]["price"] == 0.0
