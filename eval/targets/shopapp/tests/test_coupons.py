"""Tests for coupon validation."""


def _auth(user_id):
    return {"Authorization": "Bearer tok", "X-User-Id": str(user_id)}


def test_validate_coupon_valid(client, seed):
    resp = client.post("/api/coupons/validate",
                       json={"code": "SAVE10"},
                       headers=_auth(seed["buyer_id"]))
    assert resp.status_code == 200
    assert resp.get_json()["valid"] is True


def test_validate_coupon_invalid(client, seed):
    resp = client.post("/api/coupons/validate",
                       json={"code": "FAKECODE"},
                       headers=_auth(seed["buyer_id"]))
    assert resp.status_code == 200
    assert resp.get_json()["valid"] is False


def test_create_coupon_requires_seller(client, seed):
    resp = client.post("/api/coupons", json={
        "shop_id": seed["shop_id"],
        "code": "NEW10",
        "discount_type": "percent",
        "discount_value": 10,
    }, headers=_auth(seed["buyer_id"]))
    assert resp.status_code == 403
