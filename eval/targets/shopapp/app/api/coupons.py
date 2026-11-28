"""Coupon management endpoints."""

from flask import Blueprint, g, jsonify, request

from ..middleware.auth import require_login, require_seller
from ..models import Coupon
from ..repos import shop_repo
from ..services import coupon_service
from .. import db

bp = Blueprint("coupons", __name__, url_prefix="/api/coupons")


@bp.route("/validate", methods=["POST"])
@require_login
def validate_coupon():
    data = request.get_json() or {}
    code = data.get("code", "")
    coupon = coupon_service.get_coupon(code)
    if coupon is None:
        return jsonify({"valid": False}), 200
    eligible = coupon_service.check_eligibility(coupon, g.current_user.id)
    return jsonify({"valid": eligible, "coupon": coupon.to_dict()}), 200


@bp.route("", methods=["POST"])
@require_seller
def create_coupon():
    data = request.get_json() or {}
    shop_id = data.get("shop_id")
    if not shop_id:
        return jsonify({"error": "shop_id required"}), 400
    shop = shop_repo.get_by_id(shop_id)
    if shop is None or shop.owner_id != g.current_user.id:
        return jsonify({"error": "Shop not found or access denied"}), 403
    coupon = Coupon(
        shop_id=shop_id,
        code=data.get("code", "").upper(),
        discount_type=data.get("discount_type", "percent"),
        discount_value=data.get("discount_value", 0),
        min_order_amount=data.get("min_order_amount", 0),
        max_uses=data.get("max_uses"),
    )
    db.session.add(coupon)
    db.session.commit()
    return jsonify({"coupon": coupon.to_dict()}), 201


@bp.route("/<int:coupon_id>", methods=["DELETE"])
@require_seller
def deactivate_coupon(coupon_id):
    coupon = db.session.get(Coupon, coupon_id)
    if coupon is None:
        return jsonify({"error": "Coupon not found"}), 404
    shop = shop_repo.get_by_id(coupon.shop_id)
    if shop.owner_id != g.current_user.id:
        return jsonify({"error": "Access denied"}), 403
    coupon.is_active = False
    db.session.commit()
    return jsonify({"message": "Coupon deactivated"}), 200
