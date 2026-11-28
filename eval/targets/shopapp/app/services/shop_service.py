"""Shop management service."""

from flask import render_template

from .. import db
from ..models import Shop
from ..repos import shop_repo
from ..utils.helpers import generate_slug


def create_shop(owner_id: int, name: str, description: str = "", **kwargs) -> Shop:
    slug = generate_slug(name)
    # Ensure slug uniqueness
    base_slug = slug
    counter = 1
    while shop_repo.get_by_slug(slug):
        slug = f"{base_slug}-{counter}"
        counter += 1
    return shop_repo.create({
        "owner_id": owner_id,
        "name": name,
        "slug": slug,
        "description": description,
        **kwargs,
    })


def update_shop(shop: Shop, data: dict) -> Shop:
    return shop_repo.update(shop, data)


def get_audit_logs(shop_id: int, log_file: str) -> str:
    """Retrieve an audit log file for a shop by its filename."""
    return shop_repo.read_audit_log(shop_id, log_file)


def get_rendered_description(shop: Shop) -> str:
    """Render the shop description HTML for the public storefront page."""
    return render_template(
        "shop_description.html",
        shop_name=shop.name,
        description=shop.description or "",
    )
