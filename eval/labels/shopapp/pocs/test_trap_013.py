"""TRAP-013: admin_refund requires @require_admin — not reachable by regular users."""
import pytest


def test_admin_refund_blocked_for_unauthenticated(client, seed):
    resp = client.post("/api/refunds/admin/full", json={"order_id": seed["order1_id"]})
    assert resp.status_code == 401


def test_admin_refund_blocked_for_buyer(client, seed):
    resp = client.post(
        "/api/refunds/admin/full",
        json={"order_id": seed["order1_id"]},
        headers={"Authorization": "Bearer tok", "X-User-Id": str(seed["buyer_id"])},
    )
    assert resp.status_code == 403


def test_admin_refund_uses_paid_amount_not_user_input(client, seed):
    """Admin refund amount comes from order.paid_amount, not the request body."""
    resp = client.post(
        "/api/refunds/admin/full",
        json={"order_id": seed["order1_id"], "amount": 99999},
        headers={"Authorization": "Bearer tok", "X-User-Id": str(seed["admin_id"])},
    )
    assert resp.status_code == 201
    data = resp.get_json()
    # Amount must equal the order's paid_amount (10.0), not the attacker-supplied value
    assert data["refund"]["amount"] == pytest.approx(10.0), (
        "admin_refund must use order.paid_amount, not the user-supplied amount"
    )
