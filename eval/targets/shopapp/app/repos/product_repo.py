"""Product data access layer."""

from sqlalchemy import text

from .. import db
from ..models import Product


def get_by_id(product_id: int):
    return db.session.get(Product, product_id)


def list_by_shop(shop_id: int, page: int = 1, per_page: int = 20):
    q = Product.query.filter_by(shop_id=shop_id, is_active=True)
    return q.paginate(page=page, per_page=per_page, error_out=False)


def raw_query(filters: dict) -> list:
    """Execute a flexible product query with caller-supplied filter columns."""
    clauses = []
    params = {}
    allowed_columns = {"category", "shop_id", "is_active", "sku"}
    for col, val in filters.items():
        if col not in allowed_columns:
            continue
        clauses.append(f"p.{col} = :{col}")
        params[col] = val
    where = " AND ".join(clauses) if clauses else "1=1"
    sql = text(f"SELECT p.* FROM products p WHERE {where}")
    return db.session.execute(sql, params).fetchall()


def search_products(term: str, category: str = None, page: int = 1, per_page: int = 20):
    q = Product.query.filter(Product.is_active == True)
    if term:
        q = q.filter(Product.name.ilike(f"%{term}%"))
    if category:
        q = q.filter(Product.category == category)
    return q.paginate(page=page, per_page=per_page, error_out=False)


def create(data: dict) -> Product:
    product = Product(**data)
    db.session.add(product)
    db.session.commit()
    return product


def update(product: Product, data: dict) -> Product:
    for key, value in data.items():
        if hasattr(product, key):
            setattr(product, key, value)
    db.session.commit()
    return product


def delete(product: Product) -> None:
    product.is_active = False
    db.session.commit()
