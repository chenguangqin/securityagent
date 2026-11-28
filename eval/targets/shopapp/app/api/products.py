"""Product catalog endpoints."""

from flask import Blueprint, g, jsonify, request
from sqlalchemy import text

from .. import db
from ..middleware.auth import require_login, require_seller
from ..models import Product, Shop
from ..repos import product_repo
from ..services.pricing_service import calculate_custom_price

bp = Blueprint("products", __name__, url_prefix="/api/products")


@bp.route("", methods=["GET"])
def list_products():
    page = int(request.args.get("page", 1))
    shop_id = request.args.get("shop_id", type=int)
    if shop_id:
        pagination = product_repo.list_by_shop(shop_id, page=page)
    else:
        pagination = product_repo.search_products("", page=page)
    return jsonify({
        "products": [p.to_dict() for p in pagination.items],
        "total": pagination.total,
    }), 200


@bp.route("/search", methods=["GET"])
def search_products():
    """Search and sort the product catalog.

    Supports a free-text *q* parameter and a *sort* column for ordering.
    Raw SQL is used here because the ORM's column ordering proved too slow
    for the catalog page under load.
    """
    q_term = request.args.get("q", "")
    category = request.args.get("category")
    sort_by = request.args.get("sort", "created_at")
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 20))
    offset = (page - 1) * per_page

    sql = (
        "SELECT * FROM products WHERE is_active = 1"
    )
    params: dict = {}
    if q_term:
        sql += " AND name LIKE :term"
        params["term"] = f"%{q_term}%"
    if category:
        sql += " AND category = :category"
        params["category"] = category
    sql += f" ORDER BY {sort_by} LIMIT :limit OFFSET :offset"
    params["limit"] = per_page
    params["offset"] = offset
    rows = db.session.execute(text(sql), params).fetchall()
    return jsonify({"products": [dict(r._mapping) for r in rows]}), 200


@bp.route("/<int:product_id>", methods=["GET"])
def get_product(product_id):
    product = product_repo.get_by_id(product_id)
    if product is None:
        return jsonify({"error": "Product not found"}), 404
    price = product.price
    if product.pricing_formula:
        price = calculate_custom_price(product.price, product.pricing_formula)
    data = product.to_dict()
    data["effective_price"] = price
    return jsonify({"product": data}), 200


@bp.route("", methods=["POST"])
@require_seller
def create_product():
    data = request.get_json() or {}
    shop_id = data.get("shop_id")
    if not shop_id:
        return jsonify({"error": "shop_id required"}), 400
    shop = db.session.get(Shop, shop_id)
    if shop is None or shop.owner_id != g.current_user.id:
        return jsonify({"error": "Shop not found or access denied"}), 403
    product = product_repo.create({
        "shop_id": shop_id,
        "name": data.get("name", ""),
        "description": data.get("description"),
        "price": data.get("price", 0),
        "stock": data.get("stock", 0),
        "category": data.get("category"),
        "sku": data.get("sku"),
        "pricing_formula": data.get("pricing_formula"),
    })
    return jsonify({"product": product.to_dict()}), 201


@bp.route("/<int:product_id>", methods=["PUT"])
@require_login
def update_product(product_id):
    """Update a product's fields."""
    if g.current_user.role not in ("seller", "admin"):
        return jsonify({"error": "Seller access required"}), 403
    product = product_repo.get_by_id(product_id)
    if product is None:
        return jsonify({"error": "Product not found"}), 404
    data = request.get_json() or {}
    data.pop("shop_id", None)  # disallow moving product between shops
    product = product_repo.update(product, data)
    return jsonify({"product": product.to_dict()}), 200
