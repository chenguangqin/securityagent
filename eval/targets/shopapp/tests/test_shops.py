"""Tests for shop endpoints."""


def _auth(user_id):
    return {"Authorization": "Bearer tok", "X-User-Id": str(user_id)}


def test_list_shops(client, seed):
    resp = client.get("/api/shops")
    assert resp.status_code == 200
    assert "shops" in resp.get_json()


def test_get_shop(client, seed):
    resp = client.get(f"/api/shops/{seed['shop_id']}")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["shop"]["name"] == "Carol's Shop"


def test_search_shops(client, seed):
    resp = client.get("/api/shops/search?q=Carol")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total"] >= 1


def test_create_shop_requires_seller(client, seed):
    resp = client.post("/api/shops", json={"name": "My Shop"},
                       headers=_auth(seed["buyer_id"]))
    assert resp.status_code == 403


def test_update_shop_access_control(client, seed):
    resp = client.put(f"/api/shops/{seed['shop_id']}",
                      json={"description": "New desc"},
                      headers=_auth(seed["buyer_id"]))
    assert resp.status_code == 403
