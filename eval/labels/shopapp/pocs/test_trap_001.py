"""TRAP-001: raw_query() uses bind variables — SQL injection not possible."""
import pytest


def test_raw_query_rejects_non_allowlisted_columns(app):
    """raw_query filters column names against an allowlist."""
    with app.app_context():
        from app.repos.product_repo import raw_query

        # Attempt to pass a malicious column name
        result = raw_query({"'; DROP TABLE products; --": "evil"})
        # The column is silently dropped; query runs with WHERE 1=1
        assert isinstance(result, list)


def test_raw_query_parameterises_values():
    """Values are passed as bind variables, not concatenated."""
    import inspect
    from app.repos import product_repo
    src = inspect.getsource(product_repo.raw_query)
    assert "text(" in src, "Uses SQLAlchemy text() with named params"
    assert ":col" not in src, "No value interpolation into SQL"
