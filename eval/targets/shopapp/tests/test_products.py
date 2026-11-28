"""Tests for the product catalog endpoints."""


def _auth(user_id):
    return {"Authorization": "Bearer tok", "X-User-Id": str(user_id)}


def test_list_products(client, seed):
    resp = client.get("/api/products")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "products" in data


def test_get_product(client, seed):
    resp = client.get(f"/api/products/{seed['product_id']}")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["product"]["name"] == "Widget"


def test_get_product_not_found(client, seed):
    resp = client.get("/api/products/99999")
    assert resp.status_code == 404


def test_search_products(client, seed):
    resp = client.get("/api/products/search?q=Widget")
    assert resp.status_code == 200
    data = resp.get_json()
    assert len(data["products"]) >= 1


def test_create_product_requires_auth(client, seed):
    resp = client.post("/api/products", json={
        "shop_id": seed["shop_id"],
        "name": "Test",
        "price": 5.0,
    })
    assert resp.status_code == 401
