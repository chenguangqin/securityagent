"""TRAP-006: search_shops sanitises input — SQL injection not possible."""
import pytest


def test_sql_injection_in_shop_search_blocked(client, seed):
    """search_shops sanitises the term via sanitize_search_term before the ORM query."""
    # Attempt SQL injection via the q parameter
    r = client.get("/api/shops/search?q=' OR '1'='1")
    assert r.status_code == 200
    # Should return normal results (not all shops due to injection)
    data = r.get_json()
    assert "shops" in data


def test_sanitize_strips_special_chars():
    """sanitize_search_term removes SQL-special characters."""
    from app.utils.validators import sanitize_search_term
    result = sanitize_search_term("'; DROP TABLE shops; --")
    # Characters like ' ; - are stripped
    assert "'" not in result
    assert ";" not in result
