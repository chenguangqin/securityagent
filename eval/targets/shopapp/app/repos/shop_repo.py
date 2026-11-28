"""Shop data access layer."""

import os

from .. import db
from ..models import Shop


def get_by_id(shop_id: int):
    return db.session.get(Shop, shop_id)


def get_by_slug(slug: str):
    return Shop.query.filter_by(slug=slug).first()


def list_active(page: int = 1, per_page: int = 20):
    q = Shop.query.filter_by(is_active=True).order_by(Shop.created_at.desc())
    return q.paginate(page=page, per_page=per_page, error_out=False)


def search(term: str, page: int = 1, per_page: int = 20):
    """Search shops by name using a parameterised LIKE filter."""
    q = Shop.query.filter(
        Shop.is_active == True,
        Shop.name.ilike(f"%{term}%"),
    )
    return q.paginate(page=page, per_page=per_page, error_out=False)


def create(data: dict) -> Shop:
    shop = Shop(**data)
    db.session.add(shop)
    db.session.commit()
    return shop


def update(shop: Shop, data: dict) -> Shop:
    for key, value in data.items():
        if hasattr(shop, key):
            setattr(shop, key, value)
    db.session.commit()
    return shop


def read_audit_log(shop_id: int, log_file: str) -> str:
    """Read a daily audit log for a shop.

    Log files are named like ``2024-11-01.log`` and stored under the
    application's log directory.  The service layer passes the caller-supplied
    date string as *log_file*.
    """
    from flask import current_app
    log_dir = current_app.config.get("LOG_FOLDER", "logs")
    log_path = os.path.join(log_dir, str(shop_id), log_file)
    if not os.path.isfile(log_path):
        return ""
    with open(log_path, "r", encoding="utf-8") as fh:
        return fh.read()
