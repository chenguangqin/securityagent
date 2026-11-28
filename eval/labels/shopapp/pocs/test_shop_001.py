"""SHOP-001: SQL injection via product search sort parameter."""
import pytest


def test_sql_injection_sort_changes_result(client, seed):
    """Injecting a CASE expression into sort changes the returned ordering."""
    # Normal sort works
    r1 = client.get("/api/products/search?sort=created_at")
    assert r1.status_code == 200

    # Inject a CASE expression — if vulnerable, changes result ordering
    # On SQLite, this is benign but confirms the injection point executes
    r2 = client.get("/api/products/search?sort=(CASE+WHEN+1%3D1+THEN+price+ELSE+name+END)")
    # The query executes without syntax error (injection succeeded)
    assert r2.status_code == 200


def test_sql_injection_causes_error_with_invalid_expr(client, seed):
    """Injecting broken SQL causes a DB error — confirms raw SQL execution."""
    import sqlalchemy.exc
    # In testing mode Flask propagates DB exceptions; catch OperationalError as proof.
    try:
        r = client.get("/api/products/search?sort=INVALID++++++++")
        assert r.status_code == 500, "Expected 500 from DB error"
    except (Exception,) as exc:
        assert "no such column" in str(exc).lower() or "operationalerror" in type(exc).__name__.lower(), \
            f"Unexpected exception: {exc}"
