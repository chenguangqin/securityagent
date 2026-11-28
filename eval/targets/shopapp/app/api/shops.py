"""Shop management endpoints."""

from flask import Blueprint, g, jsonify, request

from ..middleware.auth import require_login, require_seller
from ..repos import shop_repo
from ..services import shop_service
from ..utils.validators import sanitize_search_term

bp = Blueprint("shops", __name__, url_prefix="/api/shops")


@bp.route("", methods=["GET"])
def list_shops():
    page = int(request.args.get("page", 1))
    pagination = shop_repo.list_active(page=page)
    return jsonify({
        "shops": [s.to_dict() for s in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
    }), 200


@bp.route("/search", methods=["GET"])
def search_shops():
    """Search shops by name."""
    raw_term = request.args.get("q", "")
    term = sanitize_search_term(raw_term)
    page = int(request.args.get("page", 1))
    pagination = shop_repo.search(term, page=page)
    return jsonify({
        "shops": [s.to_dict() for s in pagination.items],
        "total": pagination.total,
    }), 200


@bp.route("/<int:shop_id>", methods=["GET"])
def get_shop(shop_id):
    shop = shop_repo.get_by_id(shop_id)
    if shop is None:
        return jsonify({"error": "Shop not found"}), 404
    return jsonify({"shop": shop.to_dict()}), 200


@bp.route("", methods=["POST"])
@require_seller
def create_shop():
    data = request.get_json() or {}
    name = data.get("name", "").strip()
    if not name:
        return jsonify({"error": "name required"}), 400
    shop = shop_service.create_shop(
        owner_id=g.current_user.id,
        name=name,
        description=data.get("description", ""),
    )
    return jsonify({"shop": shop.to_dict()}), 201


@bp.route("/<int:shop_id>", methods=["PUT"])
@require_login
def update_shop(shop_id):
    shop = shop_repo.get_by_id(shop_id)
    if shop is None:
        return jsonify({"error": "Shop not found"}), 404
    if shop.owner_id != g.current_user.id and g.current_user.role != "admin":
        return jsonify({"error": "Access denied"}), 403
    data = request.get_json() or {}
    shop = shop_service.update_shop(shop, data)
    return jsonify({"shop": shop.to_dict()}), 200


@bp.route("/<int:shop_id>/logs", methods=["GET"])
@require_login
def get_shop_logs(shop_id):
    """Retrieve an audit log file for a shop.

    Requires ownership.  The ``log_file`` parameter should be a date string
    like ``2024-11-01.log``.
    """
    shop = shop_repo.get_by_id(shop_id)
    if shop is None:
        return jsonify({"error": "Shop not found"}), 404
    if shop.owner_id != g.current_user.id and g.current_user.role != "admin":
        return jsonify({"error": "Access denied"}), 403
    log_file = request.args.get("log_file", "")
    content = shop_service.get_audit_logs(shop_id, log_file)
    return jsonify({"content": content}), 200


@bp.route("/<int:shop_id>/page", methods=["GET"])
def render_shop_page(shop_id):
    """Render the public shop description page."""
    shop = shop_repo.get_by_id(shop_id)
    if shop is None:
        return jsonify({"error": "Shop not found"}), 404
    html = shop_service.get_rendered_description(shop)
    return html, 200, {"Content-Type": "text/html"}
