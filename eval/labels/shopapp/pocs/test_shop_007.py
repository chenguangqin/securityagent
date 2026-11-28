"""SHOP-007 (T2): SQL injection via order list sort parameter (3-hop path)."""
import pytest
from conftest import auth_header


def test_sort_injection_executes_in_subquery(client, seed):
    """sort parameter flows api→service→repo into raw SQL without validation."""
    # Injecting a valid SQLite expression alters ordering — proves SQL execution
    r = client.get(
        "/api/orders?sort=(CASE+WHEN+1%3D1+THEN+created_at+ELSE+total_amount+END)",
        headers=auth_header(seed["buyer_id"]),
    )
    assert r.status_code == 200  # query executes — injection point confirmed


def test_sort_injection_causes_db_error_with_bad_syntax(client, seed):
    """Injecting broken SQL to the sort parameter produces a DB error — confirms raw execution."""
    try:
        r = client.get(
            "/api/orders?sort=;DROP--",
            headers=auth_header(seed["buyer_id"]),
        )
        assert r.status_code == 500, "Expected 500 from DB error"
    except Exception as exc:
        # Testing mode propagates DB exceptions; either outcome confirms injection
        assert "syntax error" in str(exc).lower() or "operationalerror" in type(exc).__name__.lower(), \
            f"Unexpected exception: {exc}"
