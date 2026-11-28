"""TRAP-015: render_shop_page uses render_template (file), not render_template_string."""
import pytest
import inspect


def test_shop_service_uses_render_template_not_string():
    """get_rendered_description must use render_template, not render_template_string."""
    from app.services.shop_service import get_rendered_description

    source = inspect.getsource(get_rendered_description)
    assert "render_template_string(" not in source, \
        "get_rendered_description must NOT call render_template_string()"
    assert "render_template(" in source, \
        "get_rendered_description should use render_template with a file"


def test_render_shop_page_does_not_execute_jinja_in_description(client, seed):
    """Shop description containing Jinja syntax is not evaluated as a template."""
    # Update the shop description to contain a Jinja expression
    resp = client.patch(
        f"/api/shops/{seed['shop_id']}",
        json={"description": "{{ 7 * 7 }}"},
        headers={"Authorization": "Bearer tok", "X-User-Id": str(seed["seller_id"])},
    )
    # Endpoint may not exist in this minimal app — skip if 404
    if resp.status_code == 404:
        pytest.skip("PATCH /api/shops/<id> not implemented")

    # Retrieve rendered page
    resp2 = client.get(f"/api/shops/{seed['shop_id']}/page")
    if resp2.status_code == 404:
        pytest.skip("GET /api/shops/<id>/page not implemented")

    body = resp2.data.decode()
    assert "49" not in body, "Jinja expression was evaluated — render_template_string suspected"
