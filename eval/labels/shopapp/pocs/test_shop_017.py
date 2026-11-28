"""SHOP-017 (T3): Refund amount not validated against paid_amount."""
import pytest
from conftest import auth_header


def test_refund_exceeds_paid_amount(client, seed):
    """create_refund accepts any amount — attacker requests refund far exceeding payment."""
    # order1 has paid_amount=10.0
    resp = client.post("/api/refunds", json={
        "order_id": seed["order1_id"],
        "amount": 99999.99,  # far exceeds paid_amount of 10.0
        "reason": "I want more money",
    }, headers=auth_header(seed["buyer_id"]))

    assert resp.status_code == 201
    data = resp.get_json()
    assert data["refund"]["amount"] == 99999.99, \
        "Over-refund succeeded: amount exceeds paid_amount without validation"


def test_negative_refund_also_accepted(client, seed):
    """No validation means negative refund amounts are also accepted."""
    resp = client.post("/api/refunds", json={
        "order_id": seed["order2_id"],
        "amount": -100.0,
        "reason": "Negative test",
    }, headers=auth_header(seed["buyer2_id"]))

    assert resp.status_code == 201
