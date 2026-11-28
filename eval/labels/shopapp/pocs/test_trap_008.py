"""TRAP-008: apply_promo is protected by @require_login — not unauthenticated."""
import pytest


def test_apply_promo_requires_auth(client, seed):
    """Unauthenticated request to apply_promo is rejected with 401."""
    resp = client.post(
        f"/api/orders/{seed['order1_id']}/promo",
        json={"code": "SAVE10"},
    )
    assert resp.status_code == 401, \
        "@require_login correctly rejects unauthenticated request"
