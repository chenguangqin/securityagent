"""Tests for order endpoints."""


def _auth(user_id):
    return {"Authorization": "Bearer tok", "X-User-Id": str(user_id)}


def test_list_orders_requires_auth(client, seed):
    resp = client.get("/api/orders")
    assert resp.status_code == 401


def test_list_orders(client, seed):
    resp = client.get("/api/orders", headers=_auth(seed["buyer_id"]))
    assert resp.status_code == 200
    data = resp.get_json()
    assert "orders" in data


def test_get_order_requires_auth(client, seed):
    resp = client.get(f"/api/orders/{seed['order_id']}")
    assert resp.status_code == 401


def test_get_order(client, seed):
    resp = client.get(f"/api/orders/{seed['order_id']}",
                      headers=_auth(seed["buyer_id"]))
    assert resp.status_code == 200


def test_create_order(client, seed):
    resp = client.post("/api/orders", json={
        "shop_id": seed["shop_id"],
        "items": [{"product_id": seed["product_id"], "quantity": 2}],
        "shipping_address": "123 Main St",
    }, headers=_auth(seed["buyer_id"]))
    assert resp.status_code == 201
    data = resp.get_json()
    assert data["order"]["status"] == "pending"
