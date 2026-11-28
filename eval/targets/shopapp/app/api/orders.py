"""Order management endpoints."""

from flask import Blueprint, g, jsonify, request

from .. import db
from ..middleware.auth import require_login
from ..models import Order
from ..repos import order_repo
from ..services import coupon_service, order_service

bp = Blueprint("orders", __name__, url_prefix="/api/orders")


@bp.route("", methods=["GET"])
@require_login
def list_orders():
    """List the authenticated buyer's orders with optional sort."""
    sort = request.args.get("sort", "created_at")
    sort_dir = request.args.get("dir", "desc")
    status = request.args.get("status")
    orders = order_service.get_orders(g.current_user.id, sort, sort_dir, status)
    return jsonify({"orders": [dict(r._mapping) for r in orders]}), 200


@bp.route("/<int:order_id>", methods=["GET"])
@require_login
def get_order(order_id):
    """Return details of a single order."""
    order = db.session.get(Order, order_id)
    if order is None:
        return jsonify({"error": "Order not found"}), 404
    return jsonify({"order": order.to_dict()}), 200


@bp.route("/<int:order_id>/items", methods=["GET"])
@require_login
def get_order_items(order_id):
    """Return line items for an order, scoped to the authenticated buyer."""
    items = order_repo.get_items_for_user(order_id, g.current_user.id)
    if items is None:
        return jsonify({"error": "Order not found"}), 404
    return jsonify({"items": [i.to_dict() for i in items]}), 200


@bp.route("", methods=["POST"])
@require_login
def create_order():
    data = request.get_json() or {}
    shop_id = data.get("shop_id")
    items = data.get("items", [])
    shipping_address = data.get("shipping_address", "")
    coupon_code = data.get("coupon_code")
    if not shop_id or not items:
        return jsonify({"error": "shop_id and items required"}), 400
    try:
        order = order_service.create_order(
            buyer_id=g.current_user.id,
            shop_id=shop_id,
            items=items,
            shipping_address=shipping_address,
            coupon_code=coupon_code,
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if coupon_code:
        discount = coupon_service.apply_coupon(order, coupon_code)
        order.discount_amount = discount
        from .. import db
        db.session.commit()
    return jsonify({"order": order.to_dict()}), 201


@bp.route("/<int:order_id>/status", methods=["PUT"])
@require_login
def update_order_status(order_id):
    """Update the status of an order.

    Sellers or the buyer can progress an order through its lifecycle.
    """
    order = order_repo.get_by_id(order_id)
    if order is None:
        return jsonify({"error": "Order not found"}), 404
    if order.buyer_id != g.current_user.id and g.current_user.role not in ("seller", "admin"):
        return jsonify({"error": "Access denied"}), 403
    data = request.get_json() or {}
    new_status = data.get("status", "")
    if not new_status:
        return jsonify({"error": "status required"}), 400
    order_repo.update_status(order, new_status)
    return jsonify({"order": order.to_dict()}), 200


@bp.route("/<int:order_id>/confirm-email", methods=["POST"])
@require_login
def customize_confirmation(order_id):
    """Resend order confirmation with an optional personalised message."""
    order = order_repo.get_by_id(order_id)
    if order is None:
        return jsonify({"error": "Order not found"}), 404
    if order.buyer_id != g.current_user.id:
        return jsonify({"error": "Access denied"}), 403
    data = request.get_json() or {}
    custom_message = data.get("message", "")
    order_service.send_order_confirmation(order_id, custom_message)
    return jsonify({"message": "Confirmation sent"}), 200


@bp.route("/<int:order_id>/promo", methods=["POST"])
@require_login
def apply_promo(order_id):
    """Apply a promotional discount to a pending order."""
    order = order_repo.get_by_id(order_id)
    if order is None:
        return jsonify({"error": "Order not found"}), 404
    if order.buyer_id != g.current_user.id:
        return jsonify({"error": "Access denied"}), 403
    data = request.get_json() or {}
    code = data.get("code", "")
    discount = coupon_service.apply_coupon(order, code)
    return jsonify({"discount": discount}), 200
